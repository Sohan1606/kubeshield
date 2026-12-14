from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from typing import AsyncIterator

import uvicorn
from fastapi import FastAPI, HTTPException, Response
from kubernetes import config
from leader import Lease
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from responder import Cluster, process
from state_tracker import Policy

from kscore.settings import Settings
from kscore.store import Store
from kscore.telemetry import FAILURES, setup

log = logging.getLogger("controller")


def allowed_images(review: dict, store: Store) -> dict:
    try:
        r = review["request"]
        uid = r["uid"]
        spec = r["object"]["spec"]
        if not uid or r["kind"]["kind"] != "Pod" or not spec["containers"]:
            raise ValueError
        images = {
            c["image"]
            for k in ("containers", "initContainers", "ephemeralContainers")
            for c in spec.get(k, [])
        }
        if not all(isinstance(v, str) and v for v in images):
            raise ValueError
    except (TypeError, KeyError, ValueError) as exc:
        raise HTTPException(400, "Invalid admission review") from exc
    denied = store.blocked(images)
    res = {"uid": uid, "allowed": not denied}
    if denied:
        res["status"] = {"code": 403, "message": "Image restricted by KubeShield policy"}
    return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": res}


def create(cfg: Settings) -> FastAPI:
    setup("controller")
    store = Store(cfg)
    last = [0.0]

    async def worker() -> None:
        if cfg.mode == "cluster":
            config.load_incluster_config()
            api = Cluster()
            leader = Lease(cfg.namespace)
        else:
            api = None
            leader = None
        next_renew = 0.0
        active = False
        policy = Policy()
        while True:
            try:
                if time.monotonic() >= next_renew:
                    active = not leader or await asyncio.to_thread(leader.renew)
                    if active:
                        if api:
                            raw = await asyncio.to_thread(
                                api.custom.get_namespaced_custom_object,
                                "kubeshield.ai",
                                "v1",
                                cfg.namespace,
                                "responsepolicies",
                                "default",
                                _request_timeout=4,
                            )
                            policy = Policy.model_validate(raw["spec"])
                        await asyncio.to_thread(store.reconcile_stale)
                    next_renew = time.monotonic() + 10
                busy = active and await asyncio.to_thread(process, store, cfg, policy, api)
                last[0] = time.monotonic()
                await asyncio.sleep(0.01 if busy else 0.75)
            except Exception as e:
                active = False
                next_renew = 0.0
                FAILURES.labels("scheduler").inc()
                log.error("scheduler paused: %s", type(e).__name__)
                await asyncio.sleep(3)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        store.prepare()
        task = asyncio.create_task(worker())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            store.close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    FastAPIInstrumentor.instrument_app(app, excluded_urls="metrics,readyz,healthz")

    @app.get("/metrics")
    def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @app.get("/healthz")
    def health() -> dict:
        return {"ok": True}

    @app.get("/readyz")
    def ready() -> dict:
        if not last[0] or time.monotonic() - last[0] > 90 or not store.ready():
            raise HTTPException(503, "Unavailable")
        return {"ready": True}

    @app.post("/validate")
    def validate(review: dict) -> dict:
        if not cfg.admission:
            raise HTTPException(404)
        return allowed_images(review, store)

    return app


if __name__ == "__main__":
    cfg = Settings.env("controller")
    opts = {}
    if cfg.admission:
        opts = {"ssl_keyfile": str(cfg.tls / "tls.key"), "ssl_certfile": str(cfg.tls / "tls.crt")}
    uvicorn.run(create(cfg), host="0.0.0.0", port=8090, access_log=False, proxy_headers=False, **opts)
