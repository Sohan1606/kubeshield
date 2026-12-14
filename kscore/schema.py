"""Shared SQL schema. Timescale hypertables use real UTC timestamptz columns,
not ISO text. Mutable workflow rows remain regular PostgreSQL tables.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    MetaData,
    Table,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy import Boolean as B
from sqlalchemy import Column as C
from sqlalchemy import Float as F
from sqlalchemy import Integer as I
from sqlalchemy import Text as S
from sqlalchemy.dialects.postgresql import JSONB


class Epoch(TypeDecorator[float]):
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: float | None, dialect) -> datetime | None:
        return datetime.fromtimestamp(value, timezone.utc) if value is not None else None

    def process_result_value(self, value: datetime | None, dialect) -> float | None:
        if value is None:
            return None
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).timestamp()


m = MetaData()
J = JSON().with_variant(JSONB(), "postgresql")
T = Epoch
version = Table("ks_schema", m, C("version", I, primary_key=True))
receipts = Table(
    "event_receipts", m, C("id", S, primary_key=True), C("timestamp", T, nullable=False, index=True)
)
events = Table(
    "events",
    m,
    C("id", S, primary_key=True),
    C("timestamp", T, primary_key=True),
    C("node", S, nullable=False),
    C("namespace", S, nullable=False),
    C("pod", S, nullable=False),
    C("container", S, nullable=False),
    C("event_type", S, nullable=False),
    C("source", S, nullable=False),
    C("raw_data", J, nullable=False),
)
Index("event_scope", events.c.namespace, events.c.pod, events.c.timestamp)
samples = Table(
    "threat_samples",
    m,
    C("id", S, primary_key=True),
    C("timestamp", T, primary_key=True),
    C("severity", F, nullable=False),
    C("namespace", S, nullable=False),
    C("attack_technique", S, nullable=False),
)
pods = Table(
    "pod_inventory",
    m,
    C("pod_uid", S, primary_key=True),
    C("node", S, nullable=False),
    C("namespace", S, nullable=False),
    C("pod", S, nullable=False),
    C("workload", S, nullable=False),
    C("last_seen", T, nullable=False, index=True),
)
profiles = Table(
    "profiles",
    m,
    C("name", S, primary_key=True),
    C("workload_name", S, nullable=False),
    C("namespace", S, nullable=False),
    C("container", S, nullable=False),
    C("revision", S, nullable=False),
    C("version", I, nullable=False),
    C("created_at", T, nullable=False),
    C("updated_at", T, nullable=False, index=True),
    C("profile_data", J, nullable=False),
    UniqueConstraint("namespace", "workload_name", "container", "version"),
)
runtime = Table(
    "runtime",
    m,
    C("identity", S, primary_key=True),
    C("updated", T, nullable=False, index=True),
    C("state", J, nullable=False),
)
threats = Table(
    "threats",
    m,
    C("id", S, primary_key=True),
    C("event_id", S, unique=True, nullable=False),
    C("timestamp", T, nullable=False, index=True),
    C("detected_at", T, nullable=False),
    C("responded_at", T),
    C("severity", F, nullable=False),
    C("attack_technique", S, nullable=False),
    C("title", S, nullable=False),
    C("source", S, nullable=False),
    C("node", S, nullable=False),
    C("namespace", S, nullable=False),
    C("pod", S, nullable=False),
    C("pod_uid", S, nullable=False),
    C("workload", S, nullable=False),
    C("pod_info", J, nullable=False),
    C("response_action", S, nullable=False),
    C("response_status", S, nullable=False),
    C("status", S, nullable=False),
    C("analyst_notes", S, nullable=False),
    C("finding", J, nullable=False),
    CheckConstraint("severity BETWEEN 0 AND 10"),
    CheckConstraint("status IN ('open','acknowledged','escalated','whitelisted','false_positive')"),
)
for k in ("namespace", "attack_technique", "status", "severity"):
    Index("threat_by_" + k, threats.c[k], threats.c.timestamp)
markers = Table(
    "alert_dedup", m, C("fingerprint", S, primary_key=True), C("seen", T, nullable=False, index=True)
)
exceptions = Table(
    "suppression",
    m,
    C("scope", S, primary_key=True),
    C("until", T, nullable=False),
    C("owner", S, nullable=False),
)
policies = Table(
    "rules",
    m,
    C("id", S, primary_key=True),
    C("body", J, nullable=False),
    C("version", I, nullable=False),
    C("source", S, nullable=False),
)
mutations = Table(
    "mutation_log",
    m,
    C("actor", S, primary_key=True),
    C("key", S, primary_key=True),
    C("digest", S, nullable=False),
    C("operation", S, nullable=False),
    C("target", S, nullable=False),
    C("timestamp", T, nullable=False, index=True),
    C("result", J, nullable=False),
)
notifications = Table(
    "alert_changes",
    m,
    C("seq", I, primary_key=True, autoincrement=True),
    C("created", T, nullable=False, index=True),
    C("kind", S, nullable=False),
    C("ref", S, nullable=False),
    C("payload", J, nullable=False),
)
jobs = Table(
    "response_jobs",
    m,
    C("id", S, primary_key=True),
    C("threat_id", S, ForeignKey("threats.id"), nullable=False, index=True),
    C("created", T, nullable=False),
    C("status", S, nullable=False, index=True),
    C("claimed", T),
    C("action", S),
    C("manual", S),
    C("traceparent", S, nullable=False),
    C("progress", J, nullable=False),
)
responses = Table(
    "responses",
    m,
    C("job_id", S, ForeignKey("response_jobs.id"), primary_key=True),
    C("threat_id", S, ForeignKey("threats.id"), nullable=False, index=True),
    C("timestamp", T, nullable=False),
    C("action", S, nullable=False),
    C("success", B, nullable=False),
    C("status", S, nullable=False),
    C("rollback_info", J, nullable=False),
)
state = Table(
    "pod_state",
    m,
    C("pod_uid", S, primary_key=True),
    C("value", J, nullable=False),
    C("updated", T, nullable=False),
)
blocked_images = Table(
    "blocked_images",
    m,
    C("image", S, primary_key=True),
    C("threat_id", S, nullable=False),
    C("timestamp", T, nullable=False),
)
