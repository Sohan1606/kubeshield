from __future__ import annotations

import asyncio
import logging
import time

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from kscore.telemetry import FAILURES, LATENCY

from .auth import client_address

log = logging.getLogger(__name__)


class BoundedBody:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return
        buf = bytearray()
        try:
            async with asyncio.timeout(8):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    buf.extend(message.get("body", b""))
                    if len(buf) > 65536 or b"\\u0000" in buf or b"\x00" in buf:
                        await JSONResponse({"detail": "Request body rejected"}, 413)(
                            scope, receive, send
                        )
                        return
                    if not message.get("more_body"):
                        break
        except TimeoutError:
            await JSONResponse({"detail": "Request timeout"}, 408)(scope, receive, send)
            return
        sent = False

        async def replay() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": bytes(buf), "more_body": False}

        await self.app(scope, replay, send)


async def protect(request: Request, call_next) -> Response:
    path = request.url.path
    start = time.perf_counter()
    cfg = request.app.state.cfg
    try:
        ip = client_address(request, cfg)
        if path.startswith("/api/") and not await asyncio.to_thread(
            request.app.state.store.allow, "http:" + ip, 480 if cfg.demo else 240, 60
        ):
            res = JSONResponse({"detail": "Too many requests"}, 429, headers={"Retry-After": "60"})
        else:
            res = await call_next(request)
    except Exception as e:
        FAILURES.labels("http").inc()
        log.error("request unavailable: %s", type(e).__name__)
        res = JSONResponse({"detail": "Service unavailable. Check status before retrying."}, 503)
    LATENCY.labels("http").observe(time.perf_counter() - start)
    if path.startswith("/api/"):
        res.headers["Cache-Control"] = "no-store"
    res.headers["X-Content-Type-Options"] = "nosniff"
    res.headers["Referrer-Policy"] = "no-referrer"
    res.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    res.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'"
        + ("" if cfg.demo else "; frame-ancestors 'none'")
    )
    if not cfg.demo:
        res.headers["Strict-Transport-Security"] = "max-age=31536000"
    return res
