"""Three deployment roles: detector (mTLS + workers), gateway, isolated demo."""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from kscore.errors import Conflict, Missing
from kscore.settings import Settings
from kscore.store import Store
from kscore.telemetry import FAILURES, setup

from .api.auth import Auth
from .api.middleware import BoundedBody, protect
from .api.routes import router, socket
from .ingestion.worker import consume, watch
from .pipeline import Engine, rules_for


async def housekeep(store: Store, cfg: Settings, app: FastAPI) -> None:
    tick = 0
    while True:
        await asyncio.sleep(10)
        tick += 1
        try:
            if not cfg.demo and cfg.service == "gateway":
                await asyncio.to_thread(app.state.rules.reload, [])
            if tick % 360 == 0:
                await asyncio.to_thread(store.prune)
        except Exception as e:
            FAILURES.labels("maintenance").inc()
            logging.getLogger(__name__).error("maintenance paused: %s", type(e).__name__)


def create(cfg: Settings | None = None) -> FastAPI:
    cfg = cfg or Settings.env()
    cfg.check()
    setup(cfg.service)
    store = Store(cfg)
    heartbeat = [0.0]
    tasks: list[asyncio.Task] = []

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        grpc = None
        try:
            await asyncio.to_thread(store.prepare)
            if cfg.demo or cfg.service == "detector":
                engine = await asyncio.to_thread(Engine, cfg, store)
                app.state.engine = engine
                app.state.rules = engine.rules
                if cfg.demo:
                    from .demo import play, seed

                    await asyncio.to_thread(seed, engine)
                    tasks.append(asyncio.create_task(play(engine)))
                else:
                    from kscore.streams import Streams

                    from .ingestion.server import start

                    streams = Streams(cfg, store.redis)
                    grpc = start(cfg, streams)
                    tasks.append(asyncio.create_task(consume(engine, streams, heartbeat)))
                tasks.append(asyncio.create_task(watch(engine)))
            else:
                app.state.rules = rules_for(cfg)
            if cfg.service == "gateway":
                app.state.auth = Auth(cfg, store)
            tasks.append(asyncio.create_task(housekeep(store, cfg, app)))
            yield
        finally:
            if grpc:
                grpc.stop(3).wait(4)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            store.close()

    app = FastAPI(
        title="KubeShield AI",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.cfg = cfg
    app.state.store = store
    app.add_middleware(BoundedBody)
    app.middleware("http")(protect)
    FastAPIInstrumentor.instrument_app(app, excluded_urls="healthz,readyz,metrics")

    @app.exception_handler(RequestValidationError)
    async def invalid(req: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            {
                "detail": "Invalid request",
                "fields": [".".join(map(str, x["loc"][:4]))[:80] for x in exc.errors()[:6]],
            },
            422,
        )

    @app.exception_handler(Conflict)
    async def conflict(req: Request, exc: Conflict) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, 409)

    @app.exception_handler(Missing)
    async def missing(req: Request, exc: Missing) -> JSONResponse:
        return JSONResponse({"detail": "Resource not found"}, 404)

    @app.get("/healthz")
    def live() -> dict:
        return {"ok": True}

    @app.get("/readyz")
    def ready() -> dict:
        if (
            any(t.done() for t in tasks)
            or (cfg.service == "detector" and time.monotonic() - heartbeat[0] > 90)
            or not store.ready()
        ):
            raise HTTPException(503, "Unavailable")
        return {"ready": True}

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    if cfg.service == "gateway":
        app.include_router(router)
        app.add_api_websocket_route("/ws/alerts", socket)
        if cfg.demo and cfg.static.is_dir():
            app.mount("/", StaticFiles(directory=cfg.static, html=True), name="dashboard")
    return app
