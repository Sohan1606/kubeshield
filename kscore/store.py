"""Transactional event sink, guarded mutation API and durable response outbox.
Postgres advisory locks are transaction-scoped. SQLite is demo-only and uses a
single writer. External I/O never occurs inside a workflow claim transaction.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import defaultdict
from contextlib import contextmanager
from typing import Any, Callable, Iterator
from uuid import uuid4

import redis
from pydantic_core import from_json, to_json
from sqlalchemy import Connection, and_, create_engine, event, func, or_, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sql_insert
from sqlalchemy.pool import StaticPool

from . import schema as s
from .errors import Conflict, Missing
from .events import Event
from .migrate import SCHEMA_VERSION, prepare_schema
from .settings import Settings
from .telemetry import ALERTS, FAILURES, carrier, tracer

log = logging.getLogger("store")


def encode_row(value: Any) -> str:
    # Serialize validated events directly, without first copying each nested
    # label map through model_dump and a second Python JSON encoder.
    if isinstance(value, Event):
        return value.model_dump_json(exclude_defaults=True)
    return to_json(value).decode("utf-8")


def digest(*values: Any) -> str:
    return hashlib.sha256(
        json.dumps(values, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def threat_payload(row: Any, brief: bool = False) -> dict:
    d = dict(row)
    d.update(d.pop("finding"))
    if brief:
        for key in ("chain", "signals", "mitigations", "analyst_notes", "recommendation"):
            d.pop(key, None)
    return d


def scope(t: dict) -> str:
    p = t["pod_info"]
    return digest(
        t["source"],
        p["namespace"],
        p["workload"],
        p["container"],
        p["image"],
        t["title"],
        t.get("rule_id"),
    )


class Store:
    def __init__(self, cfg: Settings) -> None:
        self.cfg = cfg
        self.pg = not cfg.db_url.startswith("sqlite:")
        self.lock = threading.RLock()
        self.local = threading.local()
        self.limits: dict[str, tuple[float, int]] = {}
        kw: dict = {
            "pool_pre_ping": True,
            "hide_parameters": True,
            "json_serializer": encode_row,
            "json_deserializer": from_json,
        }
        if self.pg:
            kw.update(
                pool_size=6,
                max_overflow=4,
                pool_timeout=4,
                pool_recycle=1200,
                connect_args={
                    "connect_timeout": 5,
                    "options": "-c statement_timeout=15000 -c lock_timeout=5000 -c idle_in_transaction_session_timeout=25000",
                },
            )
        else:
            if not cfg.demo:
                raise ValueError("SQLite only supported in training console")
            kw.update(connect_args={"check_same_thread": False, "timeout": 5}, poolclass=StaticPool)
        self.engine = create_engine(cfg.db_url, **kw)
        self.ins = pg_insert if self.pg else sql_insert
        # SQLAlchemy does not cache ON CONFLICT dialect constructs. Keep only
        # compiled statement shapes, never execution parameters or connections.
        self._upserts: dict[tuple, Any] = {}
        if not self.pg:

            @event.listens_for(self.engine, "connect")
            def configure(conn, record) -> None:
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")

        self.redis = (
            redis.Redis.from_url(
                cfg.redis_url,
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=3,
                max_connections=40,
                health_check_interval=30,
            )
            if cfg.redis_url
            else None
        )

    def prepare(self) -> None:
        if self.cfg.demo:
            prepare_schema(self.engine, False)
        if not self.ready():
            raise RuntimeError("pending migration or unavailable dependency")

    def close(self) -> None:
        if self.redis:
            self.redis.close()
        self.engine.dispose()

    def ready(self) -> bool:
        try:
            with self.tx() as c:
                ok = c.scalar(select(s.version.c.version)) == SCHEMA_VERSION
            return ok and (not self.redis or bool(self.redis.ping()))
        except Exception as exc:
            FAILURES.labels("ready").inc()
            log.warning("readiness failed: %s", type(exc).__name__)
            return False

    @contextmanager
    def tx(self) -> Iterator[Connection]:
        if not self.pg:
            self.lock.acquire()
        try:
            if getattr(self.local, "seed", None) is not None:
                yield self.local.seed
            else:
                with self.engine.begin() as c:
                    yield c
        finally:
            if not self.pg:
                self.lock.release()

    @contextmanager
    def bootstrap(self) -> Iterator[None]:
        if not self.cfg.demo:
            raise ValueError("demo only")
        with self.tx() as c:
            self.local.seed = c
            try:
                yield
            finally:
                self.local.seed = None

    def has_events(self) -> bool:
        with self.tx() as c:
            return bool(c.scalar(select(s.events.c.id).limit(1)))

    def seed_history(self, cutoff: float) -> None:
        if not self.cfg.demo:
            raise ValueError("demo only")
        with self.tx() as c:
            ids = c.scalars(
                select(s.threats.c.id)
                .where(s.threats.c.timestamp < cutoff)
                .order_by(s.threats.c.timestamp)
            ).all()
            if ids:
                c.execute(
                    s.threats.update()
                    .where(s.threats.c.id.in_(ids))
                    .values(status="acknowledged", analyst_notes="Training case reviewed.")
                )
                c.execute(
                    s.threats.update()
                    .where(s.threats.c.id.in_(ids[::13]))
                    .values(status="false_positive")
                )

    def guard(self, c: Connection, key: str) -> None:
        if self.pg:
            c.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key,0))"), {"key": key})

    def upsert(self, c: Connection, table, records: list[dict], keys: list[str]) -> None:
        if not records:
            return
        shape = (table, tuple(keys))
        cmd = self._upserts.get(shape)
        if cmd is None:
            ins = self.ins(table)
            changes = {k: ins.excluded[k] for k in table.c.keys() if k not in keys}
            # Update the entire identity and its timestamp together. A late event must
            # not supply a stale node/workload name under a newer last_seen time.
            where = ins.excluded.last_seen > table.c.last_seen if table is s.pods else None
            cmd = ins.on_conflict_do_update(index_elements=keys, set_=changes, where=where).compile(
                self.engine
            )
            self._upserts[shape] = cmd
        c.execute(cmd, records)

    def change(self, c: Connection, kind: str, ref: str, payload: dict | None = None) -> None:
        # Serialise sequence allocation until commit, so websocket cursors do
        # not skip a row from a slower concurrent transaction.
        self.guard(c, "changes")
        c.execute(
            s.notifications.insert().values(
                created=time.time(), kind=kind, ref=ref, payload=payload or {}
            )
        )

    def cursor(self) -> int:
        with self.tx() as c:
            return c.scalar(select(func.max(s.notifications.c.seq))) or 0

    def updates(self, cursor: int) -> list[dict]:
        n = s.notifications.c
        with self.tx() as c:
            return [
                {"type": r.kind, "cursor": r.seq, "id": r.ref, **r.payload}
                for r in c.execute(
                    select(s.notifications).where(n.seq > cursor).order_by(n.seq).limit(100)
                )
            ]

    def allow(self, key: str, limit: int, window: int) -> bool:
        key = "ks:rate:" + digest(key)
        if self.redis:
            # A single script makes expiry atomic even if the client disconnects.
            n = self.redis.eval(
                "local n=redis.call('INCR',KEYS[1]);if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end;return n",
                1,
                key,
                window,
            )
            return int(n) <= limit
        if not self.cfg.demo:
            raise RuntimeError("rate limiter unavailable")
        now = time.time()
        with self.lock:
            if len(self.limits) > 4096:
                self.limits = {k: v for k, v in self.limits.items() if v[0] > now}
            until, n = self.limits.get(key, (0, 0))
            until, n = (now + window, 0) if until <= now else (until, n)
            self.limits[key] = (until, n + 1)
            return n < limit

    def issue(self, key: str, value: dict, age: int) -> None:
        if not self.redis:
            raise RuntimeError("session store required")
        if not self.redis.set("ks:session:" + key, json.dumps(value), ex=age, nx=True):
            raise Conflict("Session collision")

    def session(self, key: str) -> dict | None:
        if not self.redis:
            raise RuntimeError("session store required")
        raw = self.redis.get("ks:session:" + key)
        if not raw:
            return None
        data = json.loads(raw)
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("sub"), str)
            or not isinstance(data.get("exp"), (float, int))
        ):
            return None
        return data

    def revoke(self, key: str) -> None:
        if self.redis:
            self.redis.delete("ks:session:" + key)

    def make_job(self, c: Connection, ref: str, manual: str | None = None) -> None:
        c.execute(
            s.jobs.insert().values(
                id=str(uuid4()),
                threat_id=ref,
                status="queued",
                created=time.time(),
                manual=manual,
                traceparent=carrier(),
                progress={},
            )
        )

    def commit(
        self, events: list[Event], source: str, builder: Callable, analyze: Callable, drift: Callable
    ) -> list[dict]:
        if not events:
            return []
        if len(events) > 4096:
            raise ValueError("transaction too large")
        unique = {str(e.id): e for e in events}
        out = []
        now = time.time()
        hints = {}
        with (
            self.tx() as c,
            tracer.start_as_current_span("db.commit_telemetry", record_exception=False),
        ):
            # A global receipt is separate from the time-partitioned raw rows.
            # The entire receipt, profile, detection and outbox update rolls back together.
            records = [{"id": k, "timestamp": now} for k in sorted(unique)]
            accepted = set(
                c.scalars(
                    self.ins(s.receipts).on_conflict_do_nothing().returning(s.receipts.c.id), records
                )
            )
            if not accepted:
                return []
            fresh = [(k, e) for k, e in unique.items() if k in accepted]
            batch = []
            pods = {}
            families: dict[str, list[Event]] = defaultdict(list)
            for event_id, e in fresh:
                batch.append(
                    dict(
                        id=event_id,
                        timestamp=e.timestamp,
                        node=e.node,
                        namespace=e.namespace,
                        pod=e.pod,
                        container=e.container,
                        event_type=e.event_type,
                        source=source,
                        raw_data=e,
                    )
                )
                # A redelivery or a late event cannot move inventory time backwards.
                if e.pod_uid not in pods or e.timestamp > pods[e.pod_uid]["last_seen"]:
                    pods[e.pod_uid] = dict(
                        pod_uid=e.pod_uid,
                        node=e.node,
                        pod=e.pod,
                        namespace=e.namespace,
                        workload=e.workload,
                        last_seen=e.timestamp,
                    )
                families[e.family].append(e)
            if self.pg:
                # Returning a narrow key lets the psycopg dialect use multi-row
                # inserts. Verify the write set before any profile changes.
                inserted = c.scalars(s.events.insert().returning(s.events.c.id), batch)
                if set(inserted) != accepted:
                    raise RuntimeError("incomplete event write")
            else:
                c.execute(s.events.insert(), batch)
            self.upsert(c, s.pods, [pods[k] for k in sorted(pods)], ["pod_uid"])
            changes = []
            runtimes = {}
            pending = []
            table = s.profiles.c
            identities = {}
            for family in sorted(families):
                self.guard(c, "profile:" + family)
                group = families[family]
                first = group[0]
                where = (
                    table.namespace == first.namespace,
                    table.workload_name == first.workload,
                    table.container == first.container,
                )
                revision_keys = {}
                for e in group:
                    if (e.revision, e.image) not in revision_keys:
                        revision_keys[e.revision, e.image] = e.key
                keys = set(revision_keys.values())
                local = {
                    r["name"]: dict(r)
                    for r in c.execute(select(s.profiles).where(table.name.in_(keys))).mappings()
                }
                latest = 0
                if len(local) != len(keys):
                    latest = c.scalar(select(func.max(table.version)).where(*where)) or 0
                for e in group:
                    key = revision_keys[e.revision, e.image]
                    if key not in local:
                        latest += 1
                        local[key] = builder(e, latest, self.cfg.learn)
                    p = local[key]
                    triple = (e.pod_uid, e.container_id, key)
                    if triple not in identities:
                        identities[triple] = digest(*triple)
                    ident = identities[triple]
                    if ident not in runtimes:
                        runtimes[ident] = (
                            c.scalar(select(s.runtime.c.state).where(s.runtime.c.identity == ident))
                            or {}
                        )
                    finding = analyze(e, p, runtimes[ident], source)
                    if finding:
                        pending.append(finding)
                for p in local.values():
                    previous = None
                    if p["version"] > 1:
                        previous = next(
                            (a for a in local.values() if a["version"] == p["version"] - 1), None
                        )
                    if p["version"] > 1 and not previous:
                        previous = (
                            c.execute(
                                select(s.profiles).where(*where, table.version == p["version"] - 1)
                            )
                            .mappings()
                            .first()
                        )
                    drift(p, previous)
                    changes.append(p)
            self.upsert(c, s.profiles, changes, ["name"])
            self.upsert(
                c,
                s.runtime,
                [{"identity": k, "state": v, "updated": now} for k, v in runtimes.items()],
                ["identity"],
            )
            for t in pending:
                fp = digest(scope(t), t["pod_info"]["pod_uid"], int(t["timestamp"] // 30))
                if c.scalar(
                    select(s.exceptions.c.until).where(
                        s.exceptions.c.scope == scope(t), s.exceptions.c.until > now
                    )
                ):
                    ALERTS.labels("suppressed").inc()
                    continue
                # Redis only accelerates the duplicate path. The SQL uniqueness
                # constraint is authoritative on both cache misses and restarts.
                if fp in hints:
                    ALERTS.labels("duplicate").inc()
                    continue
                if self.redis:
                    try:
                        if self.redis.exists("ks:seen:" + fp) and c.scalar(
                            select(s.markers.c.fingerprint).where(s.markers.c.fingerprint == fp)
                        ):
                            ALERTS.labels("duplicate").inc()
                            continue
                    except redis.RedisError:
                        FAILURES.labels("dedup_cache").inc()
                if not c.scalar(
                    self.ins(s.markers)
                    .values(fingerprint=fp, seen=now)
                    .on_conflict_do_nothing()
                    .returning(s.markers.c.fingerprint)
                ):
                    ALERTS.labels("duplicate").inc()
                    continue
                hints[fp] = 1
                row = {k: v for k, v in t.items() if k in s.threats.c}
                row.update(
                    {k: t["pod_info"][k] for k in ("namespace", "node", "pod", "pod_uid", "workload")}
                )
                row["finding"] = {k: v for k, v in t.items() if k not in row}
                c.execute(s.threats.insert().values(**row))
                c.execute(
                    s.samples.insert().values(
                        **{
                            k: row[k]
                            for k in ("id", "timestamp", "severity", "namespace", "attack_technique")
                        }
                    )
                )
                self.make_job(c, t["id"])
                out.append(t)
            for t in out:
                self.change(
                    c,
                    "alert",
                    t["id"],
                    {
                        "severity": t["severity"],
                        "title": t["title"],
                        "technique": t["technique"],
                        "timestamp": t["timestamp"],
                        "namespace": t["pod_info"]["namespace"],
                    },
                )
        ALERTS.labels("created").inc(len(out))
        if self.redis and hints:
            try:
                pipe = self.redis.pipeline(transaction=False)
                for fp in hints:
                    pipe.setex("ks:seen:" + fp, 90, 1)
                pipe.execute()
            except redis.RedisError:
                FAILURES.labels("dedup_cache").inc()
        return out

    def threats(
        self,
        page: int = 1,
        size: int = 25,
        hours: int = 24,
        namespace: str = "",
        pod: str = "",
        severity: str = "",
        status: str = "",
        technique: str = "",
        action: str = "",
        q: str = "",
        sort: str = "timestamp",
        asc: bool = False,
    ) -> dict:
        t = s.threats.c
        clauses = [t.timestamp >= time.time() - hours * 3600]
        for col, v in (
            (t.namespace, namespace),
            (t.pod, pod),
            (t.attack_technique, technique),
            (t.response_action, action),
        ):
            if v:
                clauses.append(col == v)
        if status:
            clauses.append(
                t.status.in_(("open", "escalated")) if status == "active" else t.status == status
            )
        if severity:
            lo, hi = {"Critical": (9, 11), "High": (6, 9), "Medium": (3, 6), "Low": (0, 3)}[severity]
            clauses.extend((t.severity >= lo, t.severity < hi))
        if q:
            clauses.append(
                or_(
                    *(
                        col.icontains(q, autoescape=True)
                        for col in (
                            t.title,
                            t.pod,
                            t.namespace,
                            t.node,
                            t.attack_technique,
                            t.workload,
                            t.response_action,
                            t.id,
                        )
                    )
                )
            )
        order = {"severity": t.severity, "timestamp": t.timestamp, "title": t.title}[sort]
        with self.tx() as c:
            total = c.scalar(select(func.count()).select_from(s.threats).where(*clauses))
            stmt = (
                select(s.threats)
                .where(*clauses)
                .order_by(order.asc() if asc else order.desc(), t.id)
                .limit(size)
                .offset((page - 1) * size)
            )
            return {
                "total": total,
                "items": [threat_payload(row, True) for row in c.execute(stmt).mappings()],
                "page": page,
                "size": size,
            }

    def detail(self, id: str) -> dict:
        with self.tx() as c:
            r = c.execute(select(s.threats).where(s.threats.c.id == id)).mappings().first()
            if not r:
                raise Missing
            t = threat_payload(r)
            t["responses"] = [
                dict(i)
                for i in c.execute(
                    select(s.responses)
                    .where(s.responses.c.threat_id == id)
                    .order_by(s.responses.c.timestamp.desc())
                    .limit(50)
                ).mappings()
            ]
            return t

    def impact(self, ref: str) -> dict:
        """One read-only inventory snapshot. No cluster lookup, job, profile or policy change."""
        now, window = time.time(), 300
        t, p = s.threats.c, s.pods.c
        family = and_(p.namespace == t.namespace, p.workload == t.workload)
        here = p.node == t.node
        same_id = p.pod_uid == t.pod_uid
        matched = and_(same_id, family, here, p.pod == t.pod)
        adjacent = and_(here, ~family)
        # The fixture namespace is reserved at ingestion. Never blend fixture
        # inventory into an agent estimate (or vice versa) on a shared node.
        origin = or_(
            and_(t.source == "fixture", p.namespace == "ks-fixtures"),
            and_(t.source == "agent", p.namespace != "ks-fixtures"),
            t.source == "demo",  # isolated SQLite, cannot ingest agent data
        )
        relevant = and_(
            p.last_seen.between(now - window, now),
            origin,
            or_(same_id, family, here),
        )
        target = (t.id, t.timestamp, t.source, t.namespace, t.pod, t.workload, t.node, t.pod_uid)
        # pod_inventory is keyed by UID. Name components cannot contain '/'.
        # Aggregate in SQL rather than relying on the truncated analytics cache.
        stmt = (
            select(
                t.id.label("threat_id"),
                t.timestamp,
                t.source,
                t.namespace,
                t.pod,
                t.workload,
                t.node,
                func.count().filter(same_id).label("uid_seen"),
                func.count().filter(matched).label("matched"),
                func.count().filter(family).label("workload_pods"),
                func.count(p.node.distinct()).filter(family).label("workload_nodes"),
                func.count().filter(and_(family, here)).label("workload_here"),
                func.count().filter(adjacent).label("other_pods"),
                func.count((p.namespace + "/" + p.workload).distinct())
                .filter(adjacent)
                .label("other_workloads"),
            )
            .select_from(s.threats.outerjoin(s.pods, relevant))
            .where(t.id == ref)
            .group_by(*target)
        )
        with self.tx() as c:
            row = c.execute(stmt).mappings().one_or_none()
        if row is None:
            raise Missing
        data = dict(row)
        seen, match = data.pop("uid_seen"), data.pop("matched")
        age = now - data.pop("timestamp")
        return {
            **data,
            "as_of": now,
            "window_seconds": window,
            "alert_fresh": 0 <= age <= window,
            "target_state": "matched" if match else "identity_changed" if seen else "not_seen",
        }

    def summary(self, hours: int, namespace: str = "") -> dict:
        # Versioned short-lived read-through; never cache identity or permissions.
        if self.redis:
            cache = "ks:summary:" + digest(hours, namespace, self.cursor())
            try:
                raw = self.redis.get(cache)
                if raw:
                    result = json.loads(raw)
                    if (
                        isinstance(result, dict)
                        and {"pods", "threats", "partial", "namespaces"} <= result.keys()
                        and all(isinstance(result[k], list) for k in ("pods", "threats", "namespaces"))
                    ):
                        return result
            except (redis.RedisError, ValueError, TypeError):
                FAILURES.labels("summary_cache").inc()
        t = s.threats.c
        p = s.pods.c
        since = time.time() - hours * 3600
        stmt = select(
            t.id,
            t.timestamp,
            t.detected_at,
            t.responded_at,
            t.severity,
            t.attack_technique.label("technique"),
            t.source,
            t.pod_uid,
            t.node,
            t.namespace,
            t.pod,
            t.workload,
            t.title,
            t.response_status,
            t.response_action,
            t.status,
        ).where(t.timestamp >= since)
        pods = select(s.pods).where(p.last_seen >= since)
        if namespace:
            stmt = stmt.where(t.namespace == namespace)
            pods = pods.where(p.namespace == namespace)
        with self.tx() as c:
            rows = [
                dict(r) for r in c.execute(stmt.order_by(t.timestamp.desc()).limit(20001)).mappings()
            ]
            inv = [dict(r) for r in c.execute(pods.limit(20001)).mappings()]
            options = list(c.scalars(select(p.namespace).distinct().order_by(p.namespace).limit(1000)))
        result = {
            "threats": rows[:20000],
            "pods": inv[:20000],
            "partial": len(rows) > 20000 or len(inv) > 20000,
            "namespaces": options,
        }
        if self.redis and len(rows) + len(inv) < 1500:
            try:
                self.redis.setex(cache, 3, json.dumps(result, separators=(",", ":")))
            except redis.RedisError:
                FAILURES.labels("summary_cache").inc()
        return result

    def profiles(self, ns: str = "", limit: int = 150, offset: int = 0) -> list[dict]:
        p = s.profiles.c
        stmt = select(s.profiles).order_by(p.updated_at.desc(), p.name).limit(limit).offset(offset)
        if ns:
            stmt = stmt.where(p.namespace == ns)
        with self.tx() as c:
            return [dict(r) for r in c.execute(stmt).mappings()]

    def profile(self, name: str, ns: str = "", version: int | None = None) -> dict:
        p = s.profiles.c
        stmt = select(s.profiles).where((p.name == name) | (p.workload_name == name))
        if ns:
            stmt = stmt.where(p.namespace == ns)
        if version:
            stmt = stmt.where(p.version == version)
        with self.tx() as c:
            rows = (
                c.execute(stmt.order_by(p.version.desc(), p.updated_at.desc()))
                .mappings()
                .fetchmany(100)
            )
            if not rows:
                raise Missing
            if len({(r["namespace"], r["container"]) for r in rows}) > 1:
                raise Conflict("Ambiguous workload; use the unique profile name")
            return dict(rows[0])

    def dirty_profiles(self) -> list[dict]:
        p = s.profiles.c
        last = p.profile_data["last_crd"].as_float()
        # Use a sync watermark independent of the resourceVersion. Multiple
        # replicas race harmlessly through optimistic Kubernetes patching.
        with self.tx() as c:
            return [
                dict(r)
                for r in c.execute(
                    select(s.profiles)
                    .where(last < time.time() - 60, last < func.extract("epoch", p.updated_at))
                    .order_by(last.asc())
                    .limit(8)
                ).mappings()
                if r["profile_data"]["last_crd"] < r["updated_at"]
            ]

    def mark_published(self, profile: dict) -> None:
        with self.tx() as c:
            p = s.profiles.c
            self.guard(
                c,
                "profile:" + "/".join(profile[k] for k in ("namespace", "workload_name", "container")),
            )
            raw = c.scalar(select(p.profile_data).where(p.name == profile["name"]))
            if raw:
                raw["last_crd"] = profile["updated_at"]
                c.execute(s.profiles.update().where(p.name == profile["name"]).values(profile_data=raw))

    def rule_list(self) -> list[dict]:
        with self.tx() as c:
            return [
                {**r.body, "source": r.source, "version": r.version}
                for r in c.execute(select(s.policies).order_by(s.policies.c.id))
            ]

    def rules(self) -> list[dict]:
        with self.tx() as c:
            return list(
                c.scalars(
                    select(s.policies.c.body)
                    .where(s.policies.c.source == "api")
                    .order_by(s.policies.c.id)
                )
            )

    def register_catalog(self, custom: list[dict]) -> None:
        with self.tx() as c:
            self.guard(c, "rule-catalog")
            rows = {
                r.id: r.body for r in c.execute(select(s.policies).where(s.policies.c.source == "crd"))
            }
            values = {r["id"]: r for r in custom}
            if rows == values:
                return
            c.execute(s.policies.delete().where(s.policies.c.source == "crd"))
            for r in custom:
                c.execute(s.policies.insert().values(id=r["id"], body=r, version=1, source="crd"))
            self.change(c, "rules", "crd")

    def mutate(self, actor: str, key: str, op: str, data: dict) -> dict:
        payload = dict(data)
        fingerprint = digest(op, payload)
        now = time.time()
        target = ""
        with self.tx() as c:
            self.guard(c, "mutation:" + actor + key)
            prior = c.execute(
                select(s.mutations).where(s.mutations.c.actor == actor, s.mutations.c.key == key)
            ).first()
            if prior:
                if prior.digest != fingerprint:
                    raise Conflict("Idempotency key already used with different input")
                return prior.result
            if op == "bulk":
                ids = sorted(set(payload["ids"]))
                rows = list(
                    c.execute(
                        select(s.threats)
                        .where(s.threats.c.id.in_(ids))
                        .order_by(s.threats.c.id)
                        .with_for_update()
                    ).mappings()
                )
                if len(rows) != len(ids):
                    raise Missing
                status = {
                    "ack": "acknowledged",
                    "escalate": "escalated",
                    "false_positive": "false_positive",
                    "whitelist": "whitelisted",
                }[payload["action"]]
                if status == "whitelisted":
                    self.upsert(
                        c,
                        s.exceptions,
                        [
                            {"scope": scope(threat_payload(t)), "owner": actor, "until": now + 86400}
                            for t in rows
                        ],
                        ["scope"],
                    )
                values = {"status": status}
                if payload.get("notes"):
                    values["analyst_notes"] = payload["notes"]
                c.execute(s.threats.update().where(s.threats.c.id.in_(ids)).values(**values))
                target = ",".join(ids)
                result = {"count": len(rows), "status": status}
                self.change(c, "triage", ids[0])
            elif op == "override":
                target = payload["threat_id"]
                t = c.execute(
                    select(s.threats).where(s.threats.c.id == target).with_for_update()
                ).first()
                if not t:
                    raise Missing
                if t.response_status in ("running", "uncertain"):
                    raise Conflict("Reconcile existing job before overriding")
                if t.response_status == "pending" and c.scalar(
                    select(s.jobs.c.id).where(
                        s.jobs.c.threat_id == target,
                        s.jobs.c.status == "queued",
                        s.jobs.c.manual.is_not(None),
                    )
                ):
                    raise Conflict("Manual request already pending")
                if t.response_status == "requested" and t.response_action == payload["action"]:
                    raise Conflict("Same action already requested")
                c.execute(
                    s.jobs.update()
                    .where(s.jobs.c.threat_id == target, s.jobs.c.status == "queued")
                    .values(status="superseded")
                )
                self.make_job(c, target, payload["action"])
                c.execute(
                    s.threats.update()
                    .where(s.threats.c.id == target)
                    .values(
                        response_status="pending",
                        response_action=payload["action"],
                        responded_at=None,
                        analyst_notes=payload["reason"],
                    )
                )
                result = {"status": "pending", "action": payload["action"]}
                self.change(c, "response", target)
            elif op in ("new_rule", "delete_rule", "update_rule"):
                self.guard(c, "rule-catalog")
                target = payload["id"]
                r = s.policies.c
                existing = c.execute(select(s.policies).where(r.id == target)).first()
                if op == "new_rule":
                    if existing or (c.scalar(select(func.count()).select_from(s.policies)) or 0) >= 192:
                        raise Conflict("Rule already exists or limit reached")
                    c.execute(
                        s.policies.insert().values(id=target, source="api", body=payload, version=1)
                    )
                    v = 1
                else:
                    if not existing:
                        raise Missing
                    if existing.source != "api" or existing.version != payload.pop("version"):
                        raise Conflict("Read-only or stale rule version")
                    v = existing.version + 1
                    if op == "delete_rule":
                        c.execute(s.policies.delete().where(r.id == target))
                    else:
                        c.execute(
                            s.policies.update().where(r.id == target).values(body=payload, version=v)
                        )
                result = {
                    "id": target,
                    "version": v,
                    "status": "deleted" if op == "delete_rule" else "saved",
                }
                self.change(c, "rules", target)
            else:
                raise ValueError("unknown operation")
            c.execute(
                s.mutations.insert().values(
                    actor=actor,
                    key=key,
                    digest=fingerprint,
                    operation=op,
                    target=target,
                    timestamp=now,
                    result=result,
                )
            )
            return result

    def claim(self, decide: Callable, policy: Any) -> dict | None:
        now = time.time()
        j = s.jobs.c
        t = s.threats.c
        with self.tx() as c:
            row = c.execute(
                # Try both locks together. A concurrent override holds its
                # threat row first, so skip that pair rather than deadlocking.
                select(s.jobs)
                .select_from(s.jobs.join(s.threats, j.threat_id == t.id))
                .where(j.status == "queued")
                .order_by(j.created, j.id)
                .limit(1)
                .with_for_update(skip_locked=True)
            ).first()
            if not row:
                return None
            r = (
                c.execute(select(s.threats).where(t.id == row.threat_id).with_for_update())
                .mappings()
                .one()
            )
            threat = threat_payload(r)
            self.guard(c, "state:" + r["pod_uid"])
            state = c.scalar(select(s.state.c.value).where(s.state.c.pod_uid == r["pod_uid"])) or {}
            action, cooldown = decide(threat, state, row.manual, now, policy)
            self.upsert(c, s.state, [dict(pod_uid=r["pod_uid"], value=state, updated=now)], ["pod_uid"])
            c.execute(
                s.jobs.update()
                .where(j.id == row.id)
                .values(claimed=now, status="running", action=action)
            )
            c.execute(
                s.threats.update()
                .where(t.id == row.threat_id)
                .values(response_action=action, response_status="running")
            )
            return {
                "id": row.id,
                "action": action,
                "manual": row.manual,
                "threat": threat,
                "cooldown": cooldown,
                "traceparent": row.traceparent,
            }

    def checkpoint(self, job: dict, info: dict) -> None:
        with self.tx() as c:
            result = c.execute(
                s.jobs.update()
                .where(s.jobs.c.id == job["id"], s.jobs.c.status == "running")
                .values(progress=info)
            )
            if result.rowcount != 1:
                raise Conflict("Claim no longer current")

    def finish(self, job: dict, status: str, info: dict) -> None:
        t = job["threat"]
        now = time.time()
        if self.cfg.demo and "detected_at" in t:
            now = min(now, t["detected_at"] + 0.22 + len(t["title"]) / 100)
        with self.tx() as c:
            result = c.execute(
                s.jobs.update()
                .where(s.jobs.c.id == job["id"], s.jobs.c.status == "running")
                .values(status=status, progress=info)
            )
            if result.rowcount != 1:
                raise Conflict("Stale job completion")
            c.execute(
                s.responses.insert().values(
                    job_id=job["id"],
                    threat_id=t["id"],
                    timestamp=now,
                    action=job["action"],
                    success=status in ("notified", "logged", "requested"),
                    status=status,
                    rollback_info=info,
                )
            )
            c.execute(
                s.threats.update()
                .where(s.threats.c.id == t["id"])
                .values(responded_at=now, response_status=status)
            )
            self.change(c, "response", t["id"], {"status": status})

    def reconcile_stale(self) -> None:
        j = s.jobs.c
        with self.tx() as c:
            stuck = c.execute(
                select(s.jobs).where(j.status == "running", j.claimed < time.time() - 300).limit(20)
            ).all()
        for r in stuck:
            self.finish(
                {"id": r.id, "action": r.action, "threat": {"id": r.threat_id}},
                "uncertain",
                {**r.progress, "error": "RestartDuringClaim"},
            )

    def block_image(self, image: str, ref: str) -> None:
        with self.tx() as c:
            c.execute(
                self.ins(s.blocked_images)
                .values(image=image, threat_id=ref, timestamp=time.time())
                .on_conflict_do_nothing()
            )

    def blocked(self, images: set[str]) -> bool:
        with self.tx() as c:
            return bool(
                c.scalar(
                    select(s.blocked_images.c.image)
                    .where(s.blocked_images.c.image.in_(images))
                    .limit(1)
                )
            )

    def prune(self) -> None:
        now = time.time()
        old = now - self.cfg.retention_days * 86400
        with self.tx() as c:
            self.guard(c, "retention")
            for table, col, limit in [
                (s.runtime, s.runtime.c.updated, now - 86400),
                (s.state, s.state.c.updated, now - 86400),
                (s.notifications, s.notifications.c.created, now - 86400),
                (s.markers, s.markers.c.seen, now - 86400),
                (s.exceptions, s.exceptions.c.until, now),
                (s.pods, s.pods.c.last_seen, now - 31 * 86400),
                (s.receipts, s.receipts.c.timestamp, old - 86400),
                (s.events, s.events.c.timestamp, old),
            ]:
                c.execute(table.delete().where(col < limit))
