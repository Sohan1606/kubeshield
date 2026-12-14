from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from escalation_engine import decide, tier
from fastapi import HTTPException
from forensics.capture import save, snapshot
from main import allowed_images
from replay import records
from responder import execute, process
from responder.target import Target
from state_tracker import Policy


@pytest.mark.parametrize(
    ("score", "expected"), [(0, 1), (2.99, 1), (3, 2), (5.99, 2), (6, 3), (8.99, 3), (9, 4), (10, 4)]
)
def test_boundaries(score: float, expected: int) -> None:
    assert tier(score) == expected


def test_cooldown_decay_escalation() -> None:
    s = {}
    t = {"severity": 1}
    p = Policy()
    assert decide(t, s, None, 100, p) == ("alert", False)
    assert decide(t, s, None, 101, p) == ("alert", True)
    assert decide(t, s, None, 102, p) == ("restrict", False)
    assert decide(t, s, None, 103, p) == ("restrict", True)
    assert decide(t, s, None, 8000, p) == ("alert", False)
    assert decide(t, s, "quarantine", 8001, p) == ("quarantine", False)


def test_rejection_of_unsafe_flags(cfg) -> None:
    with pytest.raises(ValueError):
        replace(cfg, enforce=True).check()
    with pytest.raises(ValueError):
        replace(cfg, mode="cluster", enforce=True, allow_ns=frozenset({"kube-system"})).check()


def test_simulation_never_mutates(engine, store, cfg) -> None:
    api = MagicMock()
    t = engine.ingest(records("namespace-change"), "demo")[0]
    assert process(store, cfg, Policy(), api)
    assert not api.mock_calls
    d = store.detail(t["id"])
    assert d["response_status"] == "simulated" and not d["responses"][0]["success"]
    t["source"] = "fixture"
    assert (
        execute(
            replace(cfg, mode="cluster", enforce=True),
            store,
            api,
            {"threat": t, "action": "terminate", "cooldown": False},
            Policy(),
            {},
        )
        == "simulated"
    )
    assert not api.mock_calls


def test_trigger_requires_optin_and_same_uid(engine, store, cfg) -> None:
    t = engine.ingest(records("sensitive-file"), "demo")[0]
    t["source"] = "agent"
    api = MagicMock()
    api.core.read_namespaced_pod.return_value.metadata.uid = "old-uid"
    c = replace(cfg, mode="cluster", enforce=True, allow_ns=frozenset(["ks-fixtures"]))
    job = {"threat": t, "action": "restrict", "cooldown": False}
    assert execute(c, store, api, job, Policy(), {}) == "held"
    with pytest.raises(ValueError):
        Target(api, c, t)
    assert not api.core.patch_namespaced_pod.called


def test_evidence_conflict_redaction_and_admission(engine, store, cfg, tmp_path: Path) -> None:
    t = engine.ingest(records("namespace-change"), "demo")[0]
    c = replace(cfg, evidence=tmp_path)
    data = snapshot(t, "password=never-store-this")
    assert "never-store-this" not in data["logs"]
    id = str(uuid4())
    first = save(c, id, data)
    assert first == save(c, id, data)
    with pytest.raises(ValueError):
        save(c, id, {"different": True})
    image = "demo.invalid/xyz:v1"
    review = {
        "request": {
            "uid": "a",
            "kind": {"kind": "Pod"},
            "object": {
                "spec": {
                    "containers": [{"image": "demo.invalid/b"}],
                    "initContainers": [{"image": image}],
                }
            },
        }
    }
    assert allowed_images(review, store)["response"]["allowed"]
    store.block_image(image, t["id"])
    assert not allowed_images(review, store)["response"]["allowed"]
    with pytest.raises(HTTPException):
        allowed_images({}, store)


def test_live_handler_order_with_fake_adapter(monkeypatch, cfg, engine, store, tmp_path: Path) -> None:
    from responder import quarantine_handler, restrict_handler, terminate_handler

    fake = MagicMock()
    fake.pod.metadata.resource_version = "1"
    fake.uid = "abc"
    fake.image = "registry.invalid/app:1"
    fake.name = "pod"
    fake.ns = "shop"
    fake.node = "n"
    fake.t = {"id": "abc"}
    deployment = fake.deployment.return_value
    deployment.spec.template.spec.security_context = None
    deployment.spec.template.spec.containers = []
    node = fake.api.core.read_node.return_value
    node.metadata.labels = {"kubeshield.ai/managed": "true"}
    node.spec.unschedulable = False
    info = {}
    restrict_handler.restrict(fake, info)
    assert info["seccomp"] == "rollout requested" and fake.isolate.called
    quarantine_handler.quarantine(fake, info)
    assert info["scaled_to_zero"] and info["cordoned"]
    mocked = MagicMock()
    terminate_handler.terminate(fake, mocked, info)
    mocked.block_image.assert_called_once()
    fake.api.core.delete_namespaced_pod.assert_called_once()


def test_isolation_identity_ownership_and_preconditions(cfg) -> None:
    from types import SimpleNamespace as Record

    from kubernetes.client.exceptions import ApiException
    from responder.target import MANAGED, Target

    api = MagicMock()
    p = api.core.read_namespaced_pod.return_value
    p.metadata.uid = "one"
    p.metadata.labels = {MANAGED: "true"}
    p.metadata.annotations = {}
    p.metadata.resource_version = "7"
    p.metadata.deletion_timestamp = None
    p.spec.host_pid = p.spec.host_ipc = p.spec.host_network = False
    p.spec.node_name = "worker"
    p.spec.priority_class_name = ""
    p.spec.containers = [Record(name="app", image="fixture.invalid/web:1")]
    p.status.container_statuses = [
        Record(name="app", container_id="test://c-id", image="fixture.invalid/web:1")
    ]
    p.metadata.owner_references = [
        Record(name="web-hash", uid="rs", kind="ReplicaSet", controller=True)
    ]
    rs = api.apps.read_namespaced_replica_set.return_value
    rs.metadata.uid = "rs"
    rs.metadata.owner_references = [
        Record(name="web", uid="deployment", kind="Deployment", controller=True)
    ]
    d = api.apps.read_namespaced_deployment.return_value
    d.metadata.uid = "deployment"
    d.metadata.name = "web"
    d.metadata.labels = {MANAGED: "true"}
    d.spec.template.spec.containers = p.spec.containers
    job = {
        "id": "fixture",
        "pod_info": {
            "namespace": "shop",
            "pod": "web-abc",
            "pod_uid": "one",
            "node": "worker",
            "container": "app",
            "container_id": "c-id",
            "image": "fixture.invalid/web:1",
            "workload": "web",
        },
    }
    c = replace(cfg, mode="cluster", allow_ns=frozenset({"shop"}))
    checkpoints = []
    target = Target(api, c, job, lambda v: checkpoints.append(v.copy()))
    assert target.deployment() == d
    d.spec.template.spec.containers = [Record(name="app", image="fixture.invalid/web:2")]
    with pytest.raises(ValueError, match="revision changed"):
        target.deployment()
    info = {}
    target.isolate(True, info)
    obj = api.net.create_namespaced_network_policy.call_args.args[1]
    assert obj["spec"]["egress"] == [] and obj["spec"]["policyTypes"] == ["Ingress", "Egress"]
    patch = api.core.patch_namespaced_pod.call_args.args[2]
    assert [v["value"] for v in patch[:2] if v["op"] == "test"] == ["one", "7"]
    assert len(checkpoints) == 2 and checkpoints[1]["pod_annotated"]
    api.net.create_namespaced_network_policy.side_effect = ApiException(status=409)
    old = api.net.read_namespaced_network_policy.return_value
    old.metadata.owner_references = [Record(uid="two")]
    with pytest.raises(ValueError, match="foreign policy"):
        target.isolate(True, {})
    old.metadata.owner_references = [Record(uid="one")]
    old.spec.policy_types = ["Ingress", "Egress"]
    with pytest.raises(ValueError, match="cannot relax"):
        target.isolate(False, {})
    assert not api.net.replace_namespaced_network_policy.called
    p.spec.host_pid = True
    with pytest.raises(ValueError, match="identity"):
        Target(api, c, job)


def test_lease_races_and_expiry(monkeypatch) -> None:
    from datetime import datetime, timedelta, timezone

    import leader
    from kubernetes.client.exceptions import ApiException

    api = MagicMock()
    monkeypatch.setattr(leader.client, "CoordinationV1Api", lambda: api)
    lease = leader.Lease("test")
    get = api.read_namespaced_lease
    get.side_effect = ApiException(status=404)
    assert lease.renew()
    doc = api.create_namespaced_lease.call_args.args[1]
    assert doc.spec.holder_identity == lease.owner
    get.side_effect = None
    get.return_value = doc
    doc.spec.holder_identity = "another-worker"
    assert not lease.renew() and not api.replace_namespaced_lease.called
    doc.spec.renew_time = datetime.now(timezone.utc) - timedelta(seconds=90)
    assert lease.renew() and api.replace_namespaced_lease.called
    api.replace_namespaced_lease.side_effect = ApiException(status=409)
    assert not lease.renew()
    get.side_effect = ApiException(status=403)
    with pytest.raises(ApiException):
        lease.renew()


def test_controller_routes_and_private_webhook(monkeypatch, cfg, engine) -> None:
    import main
    from fastapi.testclient import TestClient
    from responder.alert_handler import notify

    api = main.create(cfg)
    with TestClient(api) as web:
        assert web.get("/healthz").status_code == 200
        assert web.get("/metrics").status_code == 200
        assert web.post("/validate", json={}).status_code == 404
    incident = engine.ingest(records("shell-in-container"), "demo")[0]
    send = MagicMock()
    monkeypatch.setattr("responder.alert_handler.httpx.post", send)
    job = {"id": str(uuid4()), "action": "alert", "threat": incident}
    notify(replace(cfg, mode="cluster", notify="https://example.invalid"), job)
    options = send.call_args.kwargs
    assert options["headers"]["Idempotency-Key"] == job["id"]
    assert not options["follow_redirects"] and not options["trust_env"]
    assert set(options["json"]) == {"threat", "action", "severity", "technique", "namespace"}


def test_s3_duplicate_requires_same_digest(monkeypatch, tmp_path, cfg) -> None:
    s3 = MagicMock()
    s3.put_object.side_effect = TimeoutError()
    monkeypatch.setattr("boto3.client", lambda *args, **kwargs: s3)
    c = replace(cfg, mode="cluster", evidence=tmp_path, bucket="test")
    ref = str(uuid4())
    payload = {"test": 1}
    with pytest.raises(TimeoutError):
        save(c, ref, payload)
    sent = s3.put_object.call_args.kwargs
    assert sent["IfNoneMatch"] == "*" and sent["ServerSideEncryption"] == "AES256"
    s3.head_object.return_value = {"Metadata": sent["Metadata"]}
    assert save(c, ref, payload)["object_store"]
