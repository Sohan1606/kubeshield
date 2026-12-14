from __future__ import annotations

import time
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
from app.api.analytics import safe_cell
from app.api.auth import Auth, Subject
from app.api.routes import require
from app.main import create
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import HTTPException
from fastapi.testclient import TestClient


def headers() -> dict:
    return {"Origin": "http://testserver", "X-KubeShield": "console", "Idempotency-Key": str(uuid4())}


@pytest.fixture(scope="module")
def web():
    from kscore.settings import Settings

    with TestClient(create(Settings(mode="demo", db_url="sqlite://"))) as c:
        yield c


def test_session_meta_validation_and_exports(web) -> None:
    for path in (
        "/healthz",
        "/readyz",
        "/metrics",
        "/api/v1/session",
        "/api/v1/analytics",
        "/api/v1/cluster/health",
        "/api/v1/rules",
        "/api/v1/attack-matrix",
    ):
        assert web.get(path).status_code == 200
    assert web.get("/api/v1/reports/pdf").content.startswith(b"%PDF")
    assert "timestamp" in web.get("/api/v1/reports/csv").text
    assert safe_cell("=unsafe").startswith("'")
    assert web.get("/api/v1/threats?size=1000").status_code == 422
    assert web.get("/api/v1/threats?severity=Critical").json()["items"][0]["severity"] >= 9
    assert web.get("/api/v1/threats?q=%25").json()["total"] == 0
    assert web.get("/api/v1/threats/" + str(uuid4())).status_code == 404
    assert web.post("/api/v1/rules", content="x" * 70000, headers=headers()).status_code == 413
    row = web.get("/api/v1/profiles").json()[0]
    u = "/api/v1/profiles/" + row["name"]
    assert web.get(u).status_code == 200 and web.get(u + "/compare").status_code == 200


def test_preview_is_read_only_and_bound_to_a_threat(web) -> None:
    path = "/api/v1/threats/"
    row = web.get("/api/v1/threats?size=1").json()["items"][0]
    url = path + row["id"] + "/impact"
    response = web.get(url)
    assert response.status_code == 200 and "no-store" in response.headers["cache-control"]
    result = response.json()
    assert result["threat_id"] == row["id"] and result["source"] == "demo"
    assert result["target_state"] == "matched" and result["workload_pods"] == 5
    assert result["workload_nodes"] == 5 and result["workload_here"] == 1
    assert result["other_pods"] == result["other_workloads"] == 4
    assert web.get(path + "bad-id/impact").status_code == 422
    assert web.get(path + str(uuid4()) + "/impact").status_code == 404
    assert web.post(url, headers=headers()).status_code == 405


def test_csrf_mutation_replay_and_websocket(web) -> None:
    ref = web.get("/api/v1/threats").json()["items"][0]["id"]
    url = f"/api/v1/threats/{ref}/ack"
    h = headers()
    assert web.post(url, headers={**h, "Origin": "https://not-allowed.invalid"}).status_code == 403
    assert (
        web.post(url, headers={"Origin": "http://testserver", "X-KubeShield": "console"}).status_code
        == 400
    )
    with web.websocket_connect("/ws/alerts", headers={"Origin": h["Origin"]}) as ws:
        assert ws.receive_json()["type"] == "ready"
        assert web.post(url, headers=h, json={"notes": "Training case"}).status_code == 200
        assert web.post(url, headers=h, json={"notes": "Training case"}).status_code == 200
        assert web.post(url, headers=h, json={"notes": "Changed"}).status_code == 409
        assert ws.receive_json()["type"] == "triage"
    r = web.get(url[:-4])
    assert r.json()["status"] == "acknowledged"
    assert "no-store" in r.headers["cache-control"]
    assert (
        web.post(
            "/api/v1/response/override",
            headers=headers(),
            json={"threat_id": ref, "action": "alert", "reason": "Checking workflow"},
        ).status_code
        == 202
    )


def test_rules_crud_optimistic_conflict(web) -> None:
    spec = {
        "id": "trial-rule",
        "rule": "Trial thing",
        "condition": "evt.type = ptrace",
        "output": "metadata test",
        "technique": "T1046",
        "severity": 4,
    }
    url = "/api/v1/rules"
    assert web.post(url, json=spec, headers=headers()).status_code == 201
    assert web.post(url, json=spec, headers=headers()).status_code == 409
    assert web.post(url, json={**spec, "condition": "abc()"}, headers=headers()).status_code == 422
    u = url + "/trial-rule"
    assert (
        web.put(u, json={**spec, "enabled": False}, headers={**headers(), "If-Match": "1"}).status_code
        == 200
    )
    assert web.put(u, json=spec, headers={**headers(), "If-Match": "1"}).status_code == 409
    assert web.delete(u, headers={**headers(), "If-Match": "2"}).status_code == 200


def test_rate_limit_and_server_roles(store) -> None:
    assert [store.allow("test", 5, 900) for _ in range(6)] == [True] * 5 + [False]
    req = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                auth=SimpleNamespace(principal=lambda r: Subject("user", "viewer", time.time() + 5))
            )
        )
    )
    with pytest.raises(HTTPException) as e:
        require("admin")(req)
    assert e.value.status_code == 403


def test_oidc_signature_mfa_mapping_and_expiry(store, cfg) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    opt = replace(cfg, mode="lab", issuer="test", public_key=pub, identities={"oidc:exam": "viewer"})
    auth = Auth(opt, store)
    now = int(time.time())
    payload = {
        "sub": "exam",
        "iat": now,
        "exp": now + 200,
        "email_verified": True,
        "iss": "test",
        "aud": "kubeshield",
        "amr": ["mfa"],
        "role": "admin",
    }

    def issue(**extra):
        return "Bearer " + jwt.encode({**payload, **extra}, key, algorithm="RS256")

    assert auth.bearer(issue()).role == "viewer"
    for tok in (
        issue(exp=now - 1),
        issue(aud="other"),
        issue(sub="another"),
        issue(email_verified=False),
        issue(amr=[]),
        issue()[:-10] + "corruption",
    ):
        with pytest.raises(HTTPException) as e:
            auth.bearer(tok)
        assert e.value.status_code == 401
