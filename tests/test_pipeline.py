from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

import pytest
from app.ingestion.server import validate
from app.ingestion.telemetry_pb2 import Batch
from app.pipeline import Engine
from escalation_engine import decide
from replay import CASES, records
from responder import process
from state_tracker import Policy

from kscore import schema as s
from kscore.errors import Conflict, Missing
from kscore.store import Store


def test_full_pipeline(engine, cfg, store) -> None:
    rows = [e for k in CASES for e in records(k)]
    alerts = engine.ingest(rows, "demo")
    assert len(alerts) >= len(CASES)
    assert not engine.ingest(rows, "demo")
    n = 0
    while process(store, cfg, Policy()):
        n += 1
    assert n == len(alerts)
    assert store.detail(alerts[0]["id"])["responses"]
    assert store.summary(24)["pods"] and store.cursor() >= n * 2
    assert not engine.ingest([rows[0].model_copy(update={"id": uuid4()})], "demo")
    assert store.updates(0)[0]["type"] == "alert"


def test_partial_failure_rolls_back_all(monkeypatch, engine, store) -> None:
    events = records("socket-shell")
    original = store.make_job

    def fail(*a, **kw):
        raise RuntimeError("injected job write failure")

    monkeypatch.setattr(store, "make_job", fail)
    with pytest.raises(RuntimeError):
        engine.ingest(events, "demo")
    assert not store.has_events() and not store.profiles() and not store.cursor()
    monkeypatch.setattr(store, "make_job", original)
    assert len(engine.ingest(events, "demo")) == 1


def test_replay_and_duplicate_concurrency(engine, store) -> None:
    events = records("shell-in-container")
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(lambda _: engine.ingest(events, "demo"), range(4)))
    assert sum(map(len, results)) == 1
    ref = store.threats()["items"][0]["id"]
    payload = {"ids": [ref], "action": "ack", "notes": "test"}
    key = str(uuid4())
    with ThreadPoolExecutor(3) as pool:
        r = list(pool.map(lambda _: store.mutate("test", key, "bulk", payload), range(6)))
    assert r[0] == r[2] and store.cursor() == 2
    with pytest.raises(Conflict):
        store.mutate("test", key, "bulk", {**payload, "action": "escalate"})
    with pytest.raises(Missing):
        store.mutate(
            "test", str(uuid4()), "bulk", {**payload, "ids": [ref, str(uuid4())], "action": "escalate"}
        )
    assert store.detail(ref)["status"] == "acknowledged"


def test_stale_claim_not_reexecuted(store, engine, cfg) -> None:
    t = engine.ingest(records("shell-in-container"), "demo")[0]
    job = store.claim(decide, Policy())
    assert job
    with store.tx() as c:
        c.execute(s.jobs.update().values(claimed=time.time() - 600))
    store.reconcile_stale()
    assert store.detail(t["id"])["response_status"] == "uncertain"
    assert not process(store, cfg, Policy())
    with pytest.raises(Conflict):
        store.finish(job, "requested", {})


def test_restart_persists_sequence(tmp_path, cfg) -> None:
    opt = replace(cfg, db_url="sqlite:///" + str(tmp_path / "trial.db"))
    rows = records("socket-shell")
    s1 = Store(opt)
    s1.prepare()
    assert not Engine(opt, s1).ingest(rows[:2], "demo")
    s1.close()
    s2 = Store(opt)
    s2.prepare()
    assert Engine(opt, s2).ingest(rows[2:], "demo")[0]["rule_id"] == "socket-shell"
    s2.close()


def test_telemetry_validation() -> None:
    now = time.time()
    e = records("mining-traffic")[0]
    b = Batch(id=str(uuid4()), json=[e.model_dump_json().encode()])
    assert validate(b, "fixture", now)
    with pytest.raises(ValueError):
        validate(b, "agent", now)
    with pytest.raises(ValueError):
        validate(b, "fixture", now + 500)
    for raw in (b"{}", b"not json", b"1" * 20000):
        with pytest.raises(ValueError):
            validate(Batch(id=str(uuid4()), json=[raw]), "agent", now)
