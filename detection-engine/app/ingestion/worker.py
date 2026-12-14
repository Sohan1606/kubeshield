from __future__ import annotations

import asyncio
import logging
import random
import time
from typing import Any

from app.pipeline import Engine
from kscore.telemetry import FAILURES

log = logging.getLogger(__name__)


async def consume(engine: Engine, streams: Any, heartbeat: list[float]) -> None:
    delay = 0.25
    order = list(range(engine.cfg.shards))
    random.shuffle(order)
    while True:
        progress = False
        try:
            for shard in order:
                busy = await asyncio.to_thread(streams.consume_one, shard, engine.ingest)
                progress = progress or busy
                heartbeat[0] = time.monotonic()
            delay = 0.25
            await asyncio.sleep(0.005 if progress else 0.12)
        except Exception as err:
            FAILURES.labels("consume").inc()
            log.error("batch pending: %s", type(err).__name__)
            await asyncio.sleep(delay)
            delay = min(12.0, 2 * delay)


async def watch(engine: Engine) -> None:
    while True:
        await asyncio.sleep(8)
        try:
            await asyncio.to_thread(engine.refresh)
        except Exception as err:
            FAILURES.labels("rules_crd").inc()
            log.error("reconcile failed, retaining last valid rules: %s", type(err).__name__)
