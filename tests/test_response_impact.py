"""Safety and scope of the telemetry-only impact estimate. Never calls Kubernetes."""

from __future__ import annotations

import time
from uuid import uuid4

import pytest
from app.demo import event
from app.pipeline import Engine
from sqlalchemy import func, select

from kscore import schema as db
from kscore.errors import Missing
from kscore.store import Store


def test_impact_inventory_scope_and_late_identity(engine: Engine, store: Store) -> None:
    at = time.time() - 5
    alert = engine.ingest([event(0, at, "openat", path="/etc/shadow")], "demo")[0]
    ref = alert["id"]
    target = alert["pod_info"]
    node = target["node"]
    workload = target["workload"]
    # Multiple events for the same UID must not inflate counts. Delayed events
    # do not move an existing pod to its reported previous node.
    engine.ingest(
        [
            event(0, at - 1, "resource", node="late-node"),
            event(0, at - 2, "resource", node="late-node"),
            event(16, at, "resource"),
            event(32, at, "resource", node=node),
            event(32, at + 1, "resource", node=node),
            # Same workload string in a different namespace is a neighbor only.
            event(1, at, "resource", node=node, workload=workload),
            event(17, at, "resource", node=node, workload=workload),
            event(2, at, "resource", node=node),
            event(3, at, "resource"),
            event(4, at - 400, "resource", node=node),
            event(5, at + 45, "resource", node=node),
        ],
        "demo",
    )
    cursor = store.cursor()
    with store.tx() as c:
        pending = c.scalar(select(func.count()).select_from(db.jobs))
    for _ in range(2):
        view = store.impact(ref)
        assert view["target_state"] == "matched" and view["alert_fresh"]
        assert view["window_seconds"] == 300 and view["workload_pods"] == 3
        assert view["workload_nodes"] == 2 and view["workload_here"] == 2
        assert view["other_pods"] == 3 and view["other_workloads"] == 2
        assert (
            not {"pod_uid", "service_account", "image", "labels", "container_id", "chain"} & view.keys()
        )
    assert store.cursor() == cursor
    with store.tx() as c:
        assert c.scalar(select(func.count()).select_from(db.jobs)) == pending
    with pytest.raises(Missing):
        store.impact(str(uuid4()))


def test_impact_stale_identity_clock_and_reuse(engine: Engine, store: Store) -> None:
    at = time.time() - 410
    alert = engine.ingest([event(0, at, "openat", path="/etc/shadow")], "demo")[0]
    ref = alert["id"]
    v = store.impact(ref)
    assert v["target_state"] == "not_seen" and not v["alert_fresh"]
    assert v["workload_pods"] == v["workload_nodes"] == v["workload_here"] == 0
    assert v["other_pods"] == v["other_workloads"] == 0
    # The name was reused, but this is not evidence for the original UID.
    engine.ingest([event(0, at + 400, "resource", pod_uid="new-pod")], "demo")
    v = store.impact(ref)
    assert v["target_state"] == "not_seen" and v["workload_pods"] == 1
    engine.ingest([event(0, at + 400, "resource", node="other-node")], "demo")
    assert store.impact(ref)["target_state"] == "identity_changed"
    engine.ingest([event(0, at + 401, "resource")], "demo")
    v = store.impact(ref)
    assert v["target_state"] == "matched" and not v["alert_fresh"]
    with store.tx() as c:
        c.execute(db.threats.update().values(timestamp=time.time() + 30))
    assert not store.impact(ref)["alert_fresh"]


def test_impact_never_blends_agent_and_fixture_neighbors(engine: Engine, store: Store) -> None:
    now = time.time() - 1
    first = event(0, now, "openat", path="/etc/shadow")
    ref = engine.ingest([first], "demo")[0]["id"]
    engine.ingest([event(1, now, "resource", namespace="ks-fixtures", node=first.node)], "demo")
    # Change only the synthetic database's source marker to exercise the SQL boundary.
    with store.tx() as c:
        c.execute(db.threats.update().values(source="agent"))
    v = store.impact(ref)
    assert v["target_state"] == "matched" and v["other_pods"] == 0
    with store.tx() as c:
        c.execute(db.threats.update().values(source="fixture"))
    v = store.impact(ref)
    assert v["target_state"] == "not_seen" and v["other_pods"] == 1 and v["workload_pods"] == 0
