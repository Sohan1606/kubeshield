from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter
from typing import Annotated, Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from pydantic import BaseModel, ConfigDict, Field

from app.detectors.rule_engine import Rule
from app.mitre.attack_mapper import TECHNIQUES, coverage
from app.profiler.profile_builder import public
from app.profiler.profile_comparator import compare
from kscore.errors import Conflict
from kscore.events import Name
from kscore.telemetry import FAILURES

from .analytics import analyze, csv_report, pdf_report
from .auth import COOKIE, Subject, client_address, key, require, same_origin

router = APIRouter(prefix="/api/v1")
Reader = Annotated[Subject, Depends(require("viewer"))]
Analyst = Annotated[Subject, Depends(require("analyst"))]
Admin = Annotated[Subject, Depends(require("admin"))]
Hours = Annotated[int, Query(ge=1, le=720)]
Namespace = Annotated[str, Query(pattern="^[a-z0-9.-]{0,63}$")]
log = logging.getLogger(__name__)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Impact(Strict):
    """Recent observations for a hypothetical response. This is never policy authorization."""

    threat_id: UUID
    source: Literal["demo", "fixture", "agent"]
    namespace: Name
    pod: Name
    workload: Name
    node: Name
    as_of: float = Field(gt=0)
    window_seconds: Literal[300]
    alert_fresh: bool
    target_state: Literal["matched", "identity_changed", "not_seen"]
    workload_pods: int = Field(ge=0)
    workload_nodes: int = Field(ge=0)
    workload_here: int = Field(ge=0)
    other_pods: int = Field(ge=0)
    other_workloads: int = Field(ge=0)


class Bulk(Strict):
    ids: list[UUID] = Field(min_length=1, max_length=100)
    action: Literal["ack", "escalate", "false_positive", "whitelist"]
    notes: str = Field(default="", max_length=1000)


class Ack(Strict):
    notes: str = Field(default="", max_length=1000)


class Override(Strict):
    threat_id: UUID
    action: Literal["alert", "restrict", "quarantine", "terminate"]
    reason: str = Field(min_length=8, max_length=500)


def session_data(req: Request, actor: Subject | None) -> dict:
    cfg = req.app.state.cfg
    return {
        "mode": cfg.mode,
        "authenticated": actor is not None,
        "role": actor.role if actor else None,
        "subject": actor.sub if actor else None,
        "expires_at": actor.exp if actor else None,
        "enforcement": cfg.enforce,
        "cluster": "Summit · lab" if cfg.demo else cfg.namespace,
        "models": cfg.deep,
    }


@router.get("/session")
def session(request: Request) -> dict:
    try:
        actor = request.app.state.auth.session(request)
    except HTTPException as e:
        if e.status_code != 401:
            raise
        actor = None
    return session_data(request, actor)


@router.post("/session")
def create_session(request: Request, response: Response) -> dict:
    return session_data(request, request.app.state.auth.sign_in(request, response))


@router.delete("/session")
def logout(request: Request, response: Response, actor: Reader) -> dict:
    request.app.state.store.revoke(key(request.cookies.get(COOKIE, "")))
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return {"ok": True}


@router.get("/threats")
def threats(
    request: Request,
    actor: Reader,
    page: int = Query(1, ge=1, le=100000),
    size: int = Query(25, ge=1, le=100),
    hours: Hours = 24,
    namespace: Namespace = "",
    pod: str = Query("", max_length=253),
    severity: Literal["", "Critical", "High", "Medium", "Low"] = "",
    status: Literal[
        "", "open", "active", "acknowledged", "escalated", "whitelisted", "false_positive"
    ] = "",
    technique: str = Query("", max_length=12),
    action: Literal["", "alert", "restrict", "quarantine", "terminate"] = "",
    q: str = Query("", max_length=100),
    sort: Literal["timestamp", "severity", "title"] = "timestamp",
    asc: bool = False,
) -> dict:
    return request.app.state.store.threats(
        page, size, hours, namespace, pod, severity, status, technique, action, q, sort, asc
    )


@router.get("/threats/{id}")
def threat(request: Request, id: UUID, actor: Reader) -> dict:
    return request.app.state.store.detail(str(id))


@router.get("/threats/{id}/impact")
def impact(request: Request, id: UUID, actor: Reader) -> Impact:
    """Estimate workload and scheduling scope from telemetry only, without taking action."""
    return Impact.model_validate(request.app.state.store.impact(str(id)))


def change(request: Request, actor: Subject, op: str, data: dict) -> dict:
    try:
        k = str(UUID(request.headers.get("idempotency-key", "")))
    except ValueError as e:
        raise HTTPException(400, "Idempotency-Key UUID required") from e
    return request.app.state.store.mutate(actor.sub, k, op, data)


@router.post("/threats/{id}/ack")
def acknowledge(request: Request, id: UUID, actor: Analyst, body: Ack = Ack()) -> dict:
    return change(request, actor, "bulk", {"ids": [str(id)], "action": "ack", "notes": body.notes})


@router.post("/threats/bulk")
def bulk(request: Request, body: Bulk, actor: Analyst) -> dict:
    if body.action == "whitelist" and actor.role != "admin":
        raise HTTPException(403, "Allowlisting requires admin")
    if body.action in ("whitelist", "escalate", "false_positive") and len(body.notes) < 3:
        raise HTTPException(400, "Analyst reason required")
    return change(request, actor, "bulk", body.model_dump(mode="json"))


@router.post("/response/override", status_code=202)
def override(request: Request, body: Override, actor: Admin) -> dict:
    return change(request, actor, "override", body.model_dump(mode="json"))


@router.get("/profiles")
def profiles(
    request: Request,
    actor: Reader,
    namespace: Namespace = "",
    limit: int = Query(150, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100000),
) -> list[dict]:
    rows = []
    for p in request.app.state.store.profiles(namespace, limit, offset):
        d = p.pop("profile_data")
        rows.append(
            {
                **p,
                "status": d["status"],
                "anomaly": d["anomaly"],
                "image": d["image"],
                "samples": d["baseline"]["samples"],
                "added": sum(
                    len(v["added"]) for v in d["drift"].values() if isinstance(v, dict) and "added" in v
                ),
            }
        )
    return rows


@router.get("/profiles/{name}")
def profile(
    request: Request,
    name: Name,
    actor: Reader,
    namespace: Namespace = "",
    version: int | None = Query(None, ge=1),
) -> dict:
    return public(request.app.state.store.profile(name, namespace, version))


@router.get("/profiles/{name}/compare")
def compare_profiles(
    request: Request, name: Name, actor: Reader, other: Name | None = None, namespace: Namespace = ""
) -> dict:
    store = request.app.state.store
    d = store.profile(name, namespace)["profile_data"]
    return compare(
        d["baseline"],
        store.profile(other, namespace)["profile_data"]["baseline"] if other else d["current"],
    )


@router.get("/rules")
def rules(request: Request, actor: Reader) -> list[dict]:
    state = request.app.state
    return [
        {**r.model_dump(), "source": "file", "version": 1} for r in state.rules.defaults
    ] + state.store.rule_list()


def validate_rule(request: Request, r: Rule) -> dict:
    if r.id.startswith("cr-") or r.id in {v.id for v in request.app.state.rules.defaults}:
        raise Conflict("Protected rule ID")
    if r.technique not in TECHNIQUES:
        raise HTTPException(422, "Technique is not in the local catalogue")
    return r.model_dump()


@router.post("/rules", status_code=201)
def post_rule(request: Request, r: Rule, actor: Admin) -> dict:
    return change(request, actor, "new_rule", validate_rule(request, r))


@router.put("/rules/{id}")
def update_rule(request: Request, id: str, r: Rule, actor: Admin, if_match: int = Header(ge=1)) -> dict:
    if r.id != id:
        raise HTTPException(400, "Rule ID mismatch")
    return change(request, actor, "update_rule", {**validate_rule(request, r), "version": if_match})


@router.delete("/rules/{id}")
def delete_rule(request: Request, id: str, actor: Admin, if_match: int = Header(ge=1)) -> dict:
    return change(request, actor, "delete_rule", {"id": id, "version": if_match})


@router.get("/attack-matrix")
def matrix(request: Request, actor: Reader, hours: Hours = 24, namespace: Namespace = "") -> dict:
    state = request.app.state
    rows = state.store.summary(hours, namespace)["threats"]
    enabled = {r["technique"] for r in rules(request, actor) if r.get("enabled", True)}
    return coverage(enabled, Counter(r["technique"] for r in rows), deep=state.cfg.deep)


@router.get("/analytics")
def analytics(request: Request, actor: Reader, hours: Hours = 24, namespace: Namespace = "") -> dict:
    return analyze(request.app.state.store.summary(hours, namespace), hours, time.time())


@router.get("/cluster/health")
def health(request: Request, actor: Reader, hours: Hours = 24, namespace: Namespace = "") -> dict:
    data = analytics(request, actor, hours, namespace)
    return {
        k: data[k]
        for k in ("health", "pods", "nodes", "posture", "active", "severity", "time", "partial")
    }


@router.get("/reports/{fmt}")
def report(
    request: Request,
    fmt: Literal["pdf", "csv"],
    actor: Analyst,
    hours: Hours = 24,
    namespace: Namespace = "",
) -> Response:
    store = request.app.state.store
    if not store.allow("reports:" + actor.sub, 8, 60):
        raise HTTPException(429, "Report rate exceeded")
    snap = store.summary(hours, namespace)
    rows = snap["threats"]
    if snap["partial"] or (fmt == "pdf" and len(rows) > 2000):
        raise HTTPException(413, "Narrow the report period or namespace")
    data = (
        pdf_report(analyze(snap, hours, time.time()), rows, request.app.state.cfg.demo)
        if fmt == "pdf"
        else csv_report(rows)
    )
    return Response(
        data,
        media_type="application/pdf" if fmt == "pdf" else "text/csv",
        headers={"Content-Disposition": f'attachment; filename="kubeshield-{hours}h.{fmt}"'},
    )


async def socket(ws: WebSocket) -> None:
    state = ws.app.state
    store = state.store
    if not same_origin(ws, state.cfg):
        await ws.close(code=1008)
        return
    try:
        who = await asyncio.to_thread(state.auth.session, ws)
        if not await asyncio.to_thread(
            store.allow, "socket:" + who.sub + ":" + client_address(ws, state.cfg), 40, 60
        ):
            raise HTTPException(429)
        cursor = await asyncio.to_thread(store.cursor)
        await ws.accept()
        await ws.send_json({"type": "ready", "cursor": cursor})
        while True:
            if time.time() >= who.exp:
                await ws.close(1008)
                return
            try:
                msg = await asyncio.wait_for(ws.receive(), timeout=1)
                if msg["type"] == "websocket.disconnect":
                    return
                await ws.close(1008)
                return
            except asyncio.TimeoutError:
                pass
            who = await asyncio.to_thread(state.auth.session, ws)
            updates = await asyncio.to_thread(store.updates, cursor)
            for update in updates:
                await asyncio.wait_for(ws.send_json(update), timeout=3)
                cursor = update["cursor"]
    except WebSocketDisconnect:
        return
    except HTTPException:
        await ws.close(1008)
    except Exception as e:
        log.warning("socket unavailable: %s", type(e).__name__)
        FAILURES.labels("websocket").inc()
        try:
            await ws.close(1011)
        except (RuntimeError, WebSocketDisconnect):
            return
