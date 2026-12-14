"""Ephemeral PostgreSQL + Redis on private Unix sockets. Never uses a DSN from env."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Iterator
from uuid import uuid4

import grpc
import jwt
import pytest
import redis
from app.ingestion import telemetry_pb2 as pb
from app.ingestion import telemetry_pb2_grpc as rpc
from app.ingestion.server import Receiver
from app.main import create
from app.pipeline import Engine
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from replay import CASES, records
from responder import process
from sqlalchemy import create_engine, func, select, text
from starlette.websockets import WebSocketDisconnect
from state_tracker import Policy

from kscore import schema as db
from kscore.migrate import prepare_schema
from kscore.settings import Settings
from kscore.store import Store
from kscore.streams import Streams
from kscore.telemetry import carrier
from scripts.bootstrap import bundle, generate


def run(*args: str) -> None:
    x = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=35, check=False)
    if x.returncode:
        pytest.fail(x.stderr.decode()[-700:])


@contextmanager
def databases(*, timescale: bool = False) -> Iterator[tuple[str, str]]:
    """The opt-in extension test also uses normal PostgreSQL fsync and Redis AOF.
    This never connects to an existing database or reads an environment DSN.
    """
    if (
        os.name != "posix"
        or os.geteuid() == 0
        or not all(shutil.which(p) for p in ["initdb", "pg_ctl", "redis-server"])
    ):
        pytest.skip("Needs non-root local PostgreSQL + Redis test binaries on PATH")
    with tempfile.TemporaryDirectory(prefix="ksdb-") as folder:
        root = Path(folder)
        pg = str(root / "pg")
        sock = str(root / "redis.sock")
        run(
            "initdb",
            "--no-locale",
            "--encoding=UTF8",
            "-D",
            pg,
            "--auth-local=trust",
            "--auth-host=reject",
            "-U",
            "test_owner",
        )
        options = (
            "-c shared_preload_libraries=timescaledb -c timescaledb.telemetry_level=off"
            if timescale
            else "-c fsync=off"
        )
        run(
            "pg_ctl",
            "-D",
            pg,
            "-l",
            str(root / "postgres.log"),
            "-o",
            f"-c listen_addresses='' -k {folder} {options}",
            "-w",
            "start",
        )
        r = subprocess.Popen(
            [
                "redis-server",
                "--dir",
                folder,
                "--port",
                "0",
                "--unixsocket",
                sock,
                "--unixsocketperm",
                "700",
                "--save",
                "",
                "--appendonly",
                "yes" if timescale else "no",
                "--appendfsync",
                "everysec",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 4
            while not Path(sock).exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            yield f"postgresql+psycopg://test_owner@/postgres?host={folder}", f"unix://{sock}?db=0"
        finally:
            r.terminate()
            r.wait(timeout=10)
            run("pg_ctl", "-D", pg, "-m", "fast", "-w", "stop")


@pytest.fixture
def offline_trace(monkeypatch):
    # No global exporter or collector. Preserve the same W3C carrier functions
    # as the runtime, and use only an in-memory destination on this test thread.
    sink = InMemorySpanExporter()
    provider = TracerProvider(shutdown_on_exit=False)
    provider.add_span_processor(SimpleSpanProcessor(sink))
    tracer = provider.get_tracer("test")
    for mod in ("app.ingestion.server", "kscore.streams", "app.pipeline", "kscore.store", "responder"):
        monkeypatch.setattr(mod + ".tracer", tracer)
    try:
        yield tracer, sink
    finally:
        provider.shutdown()


@pytest.mark.parametrize(
    "timescale", [False, True] if os.getenv("KS_TEST_TIMESCALE") == "yes" else [False]
)
def test_live_stack(monkeypatch, timescale: bool, offline_trace) -> None:
    with databases(timescale=timescale) as (dsn, unix):
        # Tests substitute an isolated Redis Unix socket for the network client.
        real = redis.Redis.from_url
        monkeypatch.setattr(redis.Redis, "from_url", lambda url, **k: real(unix, **k))
        key = generate()
        pub = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
        cfg = Settings(
            mode="lab",
            db_url=dsn,
            redis_url="redis://unused.invalid",
            simulator=True,
            shards=2,
            issuer="test-issuer",
            public_key=pub,
            identities={"oidc:viewer": "viewer", "oidc:analyst": "analyst"},
            origin="https://testserver",
        )
        owner = create_engine(dsn)
        with owner.begin() as conn:
            conn.execute(text("create role ks_runtime login"))
        prepare_schema(owner, timescale)
        prepare_schema(owner, timescale)
        if timescale:
            with owner.connect() as c:
                assert set(
                    c.scalars(text("SELECT hypertable_name FROM timescaledb_information.hypertables"))
                ) == {"events", "threat_samples"}
                assert c.scalar(text("SHOW fsync")) == "on"
        owner.dispose()

        cfg = replace(cfg, db_url=dsn.replace("test_owner", "ks_runtime"))
        store = Store(cfg)
        store.prepare()
        streams = Streams(cfg, store.redis)
        engine = Engine(cfg, store)
        credentials = bundle(cfg.namespace, True)
        server = credentials["kubeshield-detector-tls"]
        identity = credentials["kubeshield-simulator-tls"]
        g = grpc.server(ThreadPoolExecutor(max_workers=2))
        rpc.add_TelemetryServicer_to_server(Receiver(cfg, streams), g)
        tls = grpc.ssl_server_credentials(
            [(server["tls.key"].encode(), server["tls.crt"].encode())],
            server["ca.crt"].encode(),
            require_client_auth=True,
        )
        port = g.add_secure_port("127.0.0.1:0", tls)
        g.start()
        try:
            client = grpc.ssl_channel_credentials(
                *(identity[n].encode() for n in ("ca.crt", "tls.key", "tls.crt"))
            )
            with grpc.secure_channel(
                f"127.0.0.1:{port}",
                client,
                options=[("grpc.ssl_target_name_override", "detection-engine")],
            ) as channel:
                payload = [e.model_dump_json().encode() for case in CASES for e in records(case)]
                tracer, sink = offline_trace
                with tracer.start_as_current_span("fixture.produce") as root:
                    trace_id = root.get_span_context().trace_id
                    frame = pb.Batch(id=str(uuid4()), json=payload, traceparent=carrier())
                reply = list(rpc.TelemetryStub(channel).Stream(iter([frame, frame]), timeout=8))
                assert len(reply) == 2 and reply[0].accepted == len(payload)
                invalid = pb.Batch(id=str(uuid4()), json=[b"{}"])
                with pytest.raises(grpc.RpcError) as err:
                    list(rpc.TelemetryStub(channel).Stream(iter([invalid]), timeout=3))
                assert err.value.code() == grpc.StatusCode.INVALID_ARGUMENT
        finally:
            g.stop(0).wait(5)
        for i in range(cfg.shards):
            # Inject a failure after commit but before Redis acknowledgment.
            def lost_ack(es, source):
                engine.ingest(es, source)
                raise TimeoutError("lost receipt")

            with pytest.raises(TimeoutError):
                streams.consume_one(i, lost_ack)
            assert streams.consume_one(i, engine.ingest)
            assert store.redis.xlen(streams.keys[i]) == 0
        with store.tx() as c:
            assert c.scalar(select(func.count()).select_from(db.events)) == len(payload)
            assert c.scalar(select(func.count()).select_from(db.receipts)) == len(payload)
            sample_count = c.scalar(select(func.count()).select_from(db.samples))
            assert sample_count == c.scalar(select(func.count()).select_from(db.threats))
            assert sample_count >= len(CASES)
            if timescale:
                assert set(
                    c.scalars(text("SELECT hypertable_name FROM timescaledb_information.chunks"))
                ) == {"events", "threat_samples"}
                assert store.redis.config_get("appendonly")["appendonly"] == "yes"
        # A poisoned frame is bounded: pending for review after 8 attempts,
        # not silently dropped or acknowledged as a valid event.
        stream = streams.keys[0]
        store.redis.xadd(stream, {"payload": "{invalid"})
        for _ in range(7):
            with pytest.raises(ValueError):
                streams.consume_one(0, engine.ingest)
        assert streams.consume_one(0, engine.ingest)
        assert store.redis.xlen(stream) == 0 and store.redis.xlen("ks:dead") == 1
        store.redis.xadd(stream, {"payload": "{}"})
        cap = replace(cfg, max_backlog=1, shards=1)
        with pytest.raises(BufferError):
            Streams(cap, store.redis).enqueue(records("sensitive-file"), "fixture", "")
        assert store.redis.xlen(stream) == 1
        with store.tx() as c:
            raw = c.scalar(select(db.events.c.raw_data).limit(1))
            assert raw["namespace"] == "ks-fixtures" and "id" in raw
        assert len(store.dirty_profiles()) > 0
        while process(store, cfg, Policy()):
            pass
        trace = {s.name for s in sink.get_finished_spans() if s.context.trace_id == trace_id}
        assert {
            "fixture.produce",
            "telemetry.receive",
            "streams.deliver",
            "detect.batch",
            "db.commit_telemetry",
            "response.terminate",
        } <= trace
        summary = store.summary(24)
        assert summary == store.summary(24)
        cache_keys = list(store.redis.scan_iter(match="ks:summary:*"))
        assert len(cache_keys) == 1
        store.redis.setex(cache_keys[0], 3, "{broken")
        assert store.summary(24) == summary
        assert store.threats()["total"] >= len(CASES)
        item = store.threats()["items"][0]
        assert item["response_status"] == "simulated"
        ref = item["id"]
        with TestClient(create(cfg), base_url="https://testserver") as api:
            assert api.get("/api/v1/threats").status_code == 401
            preview = "/api/v1/threats/" + ref + "/impact"
            assert api.get(preview).status_code == 401

            def token(sub: str) -> str:
                return jwt.encode(
                    dict(
                        sub=sub,
                        iat=int(time.time()),
                        exp=int(time.time()) + 600,
                        email_verified=True,
                        iss=cfg.issuer,
                        aud=cfg.audience,
                        amr=["mfa"],
                    ),
                    key,
                    algorithm="RS256",
                )

            h = {"x-kubeshield": "console", "origin": cfg.origin, "idempotency-key": str(uuid4())}
            session = api.post(
                "/api/v1/session", headers={**h, "authorization": "Bearer " + token("viewer")}
            )
            assert session.status_code == 200
            cookie = session.headers["set-cookie"]
            assert (
                "HttpOnly" in cookie
                and "Secure" in cookie
                and "SameSite=strict" in cookie
                and "token" not in session.text
            )
            assert api.get("/api/v1/analytics").status_code == 200
            impact = api.get(preview)
            assert impact.status_code == 200 and impact.json()["source"] == "fixture"
            assert impact.json()["workload_pods"] >= 1
            url = "/api/v1/threats/" + ref + "/ack"
            assert api.post(url, headers=h).status_code == 403
            auth = {**h, "authorization": "Bearer " + token("analyst")}
            with api.websocket_connect(
                "wss://testserver/ws/alerts", headers={"origin": cfg.origin}
            ) as ws:
                assert ws.receive_json()["type"] == "ready"
                # Discard the first reply after success and repeat the same exact operation.
                before = store.cursor()
                assert api.post(url, headers=auth).status_code == 200
                again = api.post(url, headers=auth)
                assert again.status_code == 200 and again.json()["count"] == 1
                assert store.cursor() == before + 1
                assert api.post(url, headers=auth, json={"notes": "different"}).status_code == 409
                assert ws.receive_json()["type"] == "triage"
                assert api.delete("/api/v1/session", headers=h).status_code == 200
                with pytest.raises(WebSocketDisconnect) as closed:
                    ws.receive_json()
                assert closed.value.code == 1008
            assert api.get("/api/v1/threats").status_code == 401
            for _ in range(4):
                assert (
                    api.post(
                        "/api/v1/session", headers={**h, "authorization": "Bearer invalid"}
                    ).status_code
                    == 401
                )
            assert (
                api.post(
                    "/api/v1/session", headers={**h, "authorization": "Bearer invalid"}
                ).status_code
                == 429
            )
        store.close()


def test_database_first_init_is_non_owner() -> None:
    """Exercise the actual entrypoint SQL against a fresh private cluster."""
    import secrets

    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import ProgrammingError

    if not shutil.which("psql"):
        pytest.skip("psql not installed")
    with databases() as (dsn, _):
        root = create_engine(dsn, isolation_level="AUTOCOMMIT")
        with root.connect() as c:
            c.exec_driver_sql("CREATE DATABASE kubeshield")
        root.dispose()
        url = make_url(dsn)
        init = Path(__file__).resolve().parents[1] / "deploy/database/10-runtime.sh"
        proc = subprocess.run(
            ["sh", str(init)],
            env={
                "PATH": os.environ["PATH"],
                "LD_LIBRARY_PATH": os.getenv("LD_LIBRARY_PATH", ""),
                "POSTGRES_USER": "test_owner",
                "POSTGRES_DB": "kubeshield",
                "PGHOST": str(url.query["host"]),
                "KS_RUNTIME_PASSWORD": secrets.token_hex(32),
            },
            capture_output=True,
            timeout=20,
        )
        if proc.returncode:
            pytest.fail("Database initialization script failed")
        url = url.set(database="kubeshield")
        owner = create_engine(url)
        prepare_schema(owner, False)
        owner.dispose()
        dbuser = create_engine(url.set(username="ks_runtime"))
        with dbuser.connect() as c:
            assert c.scalar(text("select version from ks_schema")) == 1
            assert not c.scalar(text("select rolsuper from pg_roles where rolname=current_user"))
            with pytest.raises(ProgrammingError):
                c.execute(text("CREATE TABLE schema_write_denied (x int)"))
        dbuser.dispose()


def test_private_pool_timeout_rollback_and_recovery() -> None:
    """Exercise a single private test pool, never the host or a reachable server."""
    from sqlalchemy.exc import DBAPIError

    with databases() as (dsn, unix):
        cfg = Settings(mode="lab", service="detector", db_url=dsn, redis_url=unix)
        absent = Store(replace(cfg, db_url=dsn + "/no-such-socket-directory"))
        try:
            assert not absent.ready()
            with pytest.raises(RuntimeError, match="unavailable"):
                absent.prepare()
        finally:
            absent.close()
        store = Store(cfg)
        try:
            prepare_schema(store.engine, False)
            assert store.ready()
            with ExitStack() as stack:
                for _ in range(10):
                    stack.enter_context(store.engine.connect())
                assert not store.ready()
            assert store.ready()
            # Limit only this transaction, then verify neither its partial write
            # nor its timeout setting survives the aborted transaction.
            ref = str(uuid4())
            with pytest.raises(DBAPIError) as cancelled:
                with store.tx() as c:
                    c.execute(db.receipts.insert().values(id=ref, timestamp=time.time()))
                    c.execute(text("SET LOCAL statement_timeout = '25ms'"))
                    c.execute(text("SELECT pg_sleep(0.3)"))
            assert cancelled.value.orig.sqlstate == "57014"
            with store.tx() as c:
                assert not c.scalar(select(db.receipts.c.id).where(db.receipts.c.id == ref))
                assert c.scalar(text("SHOW statement_timeout")) != "25ms"
            with store.engine.connect() as c:
                c.invalidate()
            assert store.ready()
        finally:
            store.close()
