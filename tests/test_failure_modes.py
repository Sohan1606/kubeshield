"""Safety-critical checks that need no credentials or reachable cluster."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import MagicMock
from uuid import uuid4

import jwt
import pytest
import yaml
from app.api.auth import Auth, client_address
from app.detectors.behavioral_analyzer import Behavior
from app.detectors.rule_engine import FIELDS, fields
from app.main import create
from app.profiler.kubernetes import publish
from cryptography import x509
from escalation_engine import decide
from fastapi import HTTPException
from fastapi.testclient import TestClient
from kubernetes.client.exceptions import ApiException
from replay import records
from responder import execute, process
from sqlalchemy import select
from starlette.requests import Request
from state_tracker import Policy

from kscore import schema
from kscore.errors import Conflict
from kscore.events import Event
from kscore.settings import Settings
from kscore.store import Store

ROOT = Path(__file__).resolve().parents[1]


def test_local_bootstrap_is_non_overwriting(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    (tmp_path / "dashboard").mkdir()
    for f in ["scripts/bootstrap.py", "dashboard/nginx.conf"]:
        shutil.copy(ROOT / f, tmp_path / f)
    base = [sys.executable, str(tmp_path / "scripts/bootstrap.py")]

    def invoke(*args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([*base, *args], capture_output=True, timeout=40, check=False)

    first = invoke("lab")
    assert first.returncode == 0 and not first.stdout
    assert invoke("lab").returncode != 0
    secret = tmp_path / ".secrets"
    if sys.platform != "win32":
        assert secret.stat().st_mode & 0o077 == 0
        assert (secret / "issuer.key").stat().st_mode & 0o077 == 0
    assert "listen 8443 ssl;" in (secret / "nginx.conf").read_text()
    cookie = invoke("token")
    assert cookie.returncode == 0
    claims = jwt.decode(
        cookie.stdout.strip(),
        (secret / "issuer.pub").read_bytes(),
        audience="kubeshield",
        issuer="https://lab.kubeshield.invalid",
        algorithms=["RS256"],
    )
    assert claims["exp"] - claims["iat"] == 480
    assert "ks_owner:" not in (secret / "runtime.env").read_text()
    assert "ks_runtime:" in (secret / "runtime.env").read_text()
    for local in ["dashboard", "simulator", "server"]:
        leaf = x509.load_pem_x509_certificate((secret / local / "tls.crt").read_bytes())
        ca = x509.load_pem_x509_certificate((secret / local / "ca.crt").read_bytes())
        leaf.verify_directly_issued_by(ca)
    docs = invoke("kubernetes", "--fixtures")
    assert docs.returncode == 0
    names = [doc["metadata"]["name"] for doc in yaml.safe_load_all(docs.stdout)]
    assert len(set(names)) == 7 and "kubeshield-simulator-tls" in names


def test_trusted_proxy_only(cfg: Settings) -> None:
    env = replace(cfg, mode="cluster", trusted_proxies=frozenset({"192.0.2.20/32"}))

    def who(peer: str, forwarded: str) -> str:
        req = Request(
            {
                "type": "http",
                "client": (peer, 1234),
                "headers": [(b"x-forwarded-for", forwarded.encode())],
            }
        )
        return client_address(req, env)

    assert who("192.0.2.20", "192.0.2.99") == "192.0.2.99"
    assert who("192.0.2.21", "192.0.2.99") == "192.0.2.21"
    assert who("192.0.2.20", "192.0.2.99, 192.0.2.21") == "192.0.2.20"
    with pytest.raises(ValueError):
        replace(cfg, trusted_proxies=frozenset({"0.0.0.0/0"})).check()


def test_review_bound_service_account_lifetime(cfg: Settings, store: Store) -> None:
    subject = "system:serviceaccount:test:read-only"
    auth = Auth(replace(cfg, mode="lab", identities={subject: "viewer"}), store)
    auth.kube = MagicMock()
    response = NS(authenticated=True, audiences=["kubeshield"], user=NS(username=subject))
    auth.kube.create_token_review.return_value = NS(status=response)

    def header(exp: int) -> str:
        # This fake adapter, not the untrusted sample payload, supplies the subject.
        part = (
            base64.urlsafe_b64encode(json.dumps({"exp": exp, "role": "admin"}).encode())
            .rstrip(b"=")
            .decode()
        )
        return "Bearer fixture." + part + ".reviewed"

    end = int(time.time()) + 18
    actor = auth.bearer(header(end))
    assert actor.exp == end and actor.role == "viewer"
    with pytest.raises(HTTPException) as e:
        auth.bearer(header(end - 30))
    assert e.value.status_code == 401
    response.audiences = ["not-this-service"]
    with pytest.raises(HTTPException):
        auth.bearer(header(end))
    auth.kube.create_token_review.side_effect = TimeoutError()
    with pytest.raises(HTTPException) as e:
        auth.bearer(header(end))
    assert e.value.status_code == 503


def test_dependency_failure_denies_access(monkeypatch, cfg: Settings) -> None:
    def broken(*args, **kwargs):
        raise TimeoutError("private-marker-not-for-client")

    with TestClient(create(cfg)) as api:
        monkeypatch.setattr(api.app.state.store, "allow", broken)
        res = api.get("/api/v1/threats")
        assert res.status_code == 503 and "private-marker" not in res.text
        assert api.get("/healthz").status_code == 200
        monkeypatch.setattr(api.app.state.store, "ready", lambda: False)
        assert api.get("/readyz").status_code == 503


@pytest.mark.parametrize(
    "override",
    [
        {"redis_url": "redis://unused.invalid"},
        {"admission": True},
        {"service": "detector"},
        {"allow_ns": frozenset({"bad/namespace"})},
        {"notify": "http://invalid"},
        {"max_tier": 5},
        {"identities": {"oidc:someone": "root"}},
        {"db_url": "postgresql+psycopg://invalid"},
    ],
)
def test_demo_has_no_privileged_fallback(cfg, override) -> None:
    with pytest.raises(ValueError):
        replace(cfg, **override).check()


def test_raw_roundtrip_and_per_container_sequences(engine, store: Store) -> None:
    seq = records("download-execute")
    a = seq[0]
    b = seq[1].model_copy(update={"container_id": "another-instance"})
    assert not engine.ingest([a, b, seq[-1]], "demo")
    with store.tx() as conn:
        raw = conn.scalar(select(schema.events.c.raw_data).where(schema.events.c.id == str(a.id)))
    assert Event.model_validate(raw) == a
    row = fields(a, frozenset(), frozenset())
    assert row.keys() == FIELDS and all(isinstance(value, str) for value in row.values())


def test_whitelist_blocks_unstarted_automatic_action(engine, store: Store, cfg: Settings) -> None:
    t = engine.ingest(records("shell-in-container"), "demo")[0]
    store.mutate(
        "reviewer",
        str(uuid4()),
        "bulk",
        {"ids": [t["id"]], "action": "whitelist", "notes": "expected test workload"},
    )
    api = MagicMock()
    assert process(store, cfg, Policy(), api)
    assert not api.mock_calls and store.detail(t["id"])["response_status"] == "held"
    assert not engine.ingest(records("shell-in-container"), "demo")


def test_held_before_cluster_or_destructive_action(engine, store: Store, cfg: Settings) -> None:
    t = engine.ingest(records("socket-shell"), "demo")[0]
    t["source"] = "agent"
    t["pod_info"]["namespace"] = "shop"
    job = {"id": str(uuid4()), "threat": t, "action": "terminate", "cooldown": False}
    live = replace(cfg, mode="cluster", enforce=True, allow_ns=frozenset({"shop"}), max_tier=2)
    api = MagicMock()
    policy = Policy(namespaces=["shop"], maxTier=4, allowNodeCordon=True, allowImageBlock=True)
    assert execute(live, store, api, job, policy, {}) == "held"
    t["timestamp"] = time.time() - 301
    assert execute(live, store, api, {**job, "action": "restrict"}, policy, {}) == "held"
    assert not api.mock_calls


def test_failed_evidence_write_never_executes(monkeypatch, engine, store: Store, cfg: Settings) -> None:
    import responder

    t = engine.ingest(records("sensitive-file"), "demo")[0]
    with store.tx() as c:
        c.execute(schema.threats.update().values(source="agent"))
    target = MagicMock()
    target.name = "fixture"
    monkeypatch.setattr(responder, "Target", lambda *args: target)

    def full(*args, **kwargs):
        raise OSError("synthetic disk full")

    monkeypatch.setattr(responder, "save", full)
    plan = MagicMock()
    monkeypatch.setattr(responder, "quarantine", plan)
    settings = replace(
        cfg,
        mode="cluster",
        enforce=True,
        allow_ns=frozenset(["ks-fixtures"]),
        max_tier=3,
        allow_cordon=True,
    )
    assert process(
        store,
        settings,
        Policy(maxTier=3, namespaces=["ks-fixtures"], allowNodeCordon=True),
        MagicMock(),
    )
    assert not plan.called
    assert store.detail(t["id"])["response_status"] == "uncertain"
    with pytest.raises(Conflict):
        store.mutate(
            "test",
            str(uuid4()),
            "override",
            {"threat_id": t["id"], "action": "alert", "reason": "review failure"},
        )
    assert not store.claim(decide, Policy())


def test_changed_model_digest_rejected(tmp_path: Path, cfg: Settings) -> None:
    shutil.copy(cfg.models / "lstm.json", tmp_path / "lstm.json")
    (tmp_path / "lstm.npz").write_bytes(b"not a trained model")
    with pytest.raises(ValueError, match="Invalid model artifact"):
        Behavior(tmp_path, True, allow_synthetic=True)


def test_profile_projection_conflicts_are_not_overwritten(engine, store: Store) -> None:
    row = records("shell-in-container")[0]
    engine.ingest([row], "demo")
    p = store.profile(row.key)
    api = MagicMock()
    read = api.get_namespaced_custom_object
    read.side_effect = ApiException(status=404)
    publish(api, p, "test")
    assert api.create_namespaced_custom_object.called
    read.side_effect = None
    read.return_value = {"metadata": {"resourceVersion": "53"}}
    with pytest.raises(ValueError, match="ownership"):
        publish(api, p, "test")
    assert not api.replace_namespaced_custom_object.called
    read.return_value["metadata"]["labels"] = {"app.kubernetes.io/managed-by": "kubeshield"}
    publish(api, p, "test")
    assert (
        api.replace_namespaced_custom_object.call_args.args[-1]["metadata"]["resourceVersion"] == "53"
    )


def test_replay_rejects_arbitrary_destinations(monkeypatch, capsys) -> None:
    import replay

    monkeypatch.setattr(sys, "argv", ["replay", "--case", "shell-in-container"])
    replay.main()
    fixture = Event.model_validate_json(capsys.readouterr().out.strip())
    assert fixture.namespace == "ks-fixtures"
    with pytest.raises(ValueError):
        replay.send([fixture], "unapproved.invalid:443")


def test_queue_source_cannot_impersonate_an_agent() -> None:
    from kscore.streams import Envelope

    with pytest.raises(ValueError):
        Envelope(traceparent="", source="agent", rows=records("shell-in-container"))


@pytest.mark.parametrize("failure", ["timeout", "rate", "unavailable"])
def test_incident_failure_is_not_retried(monkeypatch, engine, store, cfg, failure: str) -> None:
    """No live network. An external result can be ambiguous even after a 5xx."""
    import httpx

    t = engine.ingest(records("dns-fanout"), "demo")[0]
    with store.tx() as c:
        c.execute(schema.threats.update().values(source="agent"))
    url = "https://incident.invalid/fake"
    send = MagicMock()
    if failure == "timeout":
        send.side_effect = httpx.ReadTimeout("value-must-not-be-stored")
    else:
        send.return_value = httpx.Response(
            429 if failure == "rate" else 503,
            request=httpx.Request("POST", url),
            content=b"value-must-not-be-stored",
        )
    monkeypatch.setattr("responder.alert_handler.httpx.post", send)
    settings = replace(cfg, mode="cluster", notify=url)
    assert process(store, settings, Policy())
    assert not process(store, settings, Policy())
    send.assert_called_once()
    result = store.detail(t["id"])
    record = result["responses"][0]
    assert record["job_id"] == send.call_args.kwargs["headers"]["Idempotency-Key"]
    assert result["response_status"] == "uncertain" and not record["success"]
    assert "value-must-not-be-stored" not in json.dumps(record)
