"""Paced synthetic producer and an optional private SQLite pipeline benchmark.
No cluster or network targets. Counts accepted, not only attempted, records.
"""

from __future__ import annotations

import argparse
import json
import time
from uuid import UUID

from app.demo import event, normal
from app.ingestion.server import validate
from app.ingestion.telemetry_pb2 import Batch


def benchmark(eps: int, seconds: int, pipeline: bool, mixed: bool = False) -> dict:
    if not 1 <= eps <= 25000 or not 1 <= seconds <= 30:
        raise ValueError("use 1–25,000 EPS for 1–30 seconds")
    engine = store = None
    if pipeline:
        from app.pipeline import Engine

        from kscore.settings import Settings
        from kscore.store import Store

        cfg = Settings(mode="demo", db_url="sqlite://")
        store = Store(cfg)
        store.prepare()
        engine = Engine(cfg, store)
    count = eps * seconds
    patterns = (
        normal(0, time.time()) if mixed else [event(0, time.time(), "read", path="/app/config.yaml")]
    )
    now = time.time()
    done = 0
    late = 0
    max_delay = 0.0
    start = time.perf_counter()
    try:
        for off in range(0, count, 100):
            n = min(count - off, 100)
            frame = Batch(
                id=str(UUID(int=off)),
                json=[
                    patterns[i % len(patterns)]
                    .model_copy(update={"id": UUID(int=i), "timestamp": now + i / eps})
                    .model_dump_json(exclude_defaults=True)
                    .encode()
                    for i in range(off, off + n)
                ],
            )
            lag = time.perf_counter() - start - off / eps
            if lag < 0:
                time.sleep(-lag)
            parsed = validate(frame, "agent", time.time())
            done += len(parsed)
            if engine:
                engine.ingest(parsed, "demo")
            # Measure completion relative to the end of the offered batch, not
            # the beginning. Include validation and commit, even for the last frame.
            lag = time.perf_counter() - start - (off + n) / eps
            if lag > 0.05:
                late += n
            max_delay = max(max_delay, lag)
        elapsed = time.perf_counter() - start
        if store:
            from sqlalchemy import func, select

            from kscore.schema import events

            with store.tx() as c:
                assert c.scalar(select(func.count()).select_from(events)) == count
        return dict(
            mode="sqlite-detect-commit" if pipeline else "protobuf-validation-only",
            target_eps=eps,
            pattern="mixed-normal" if mixed else "repeated-read",
            records=done,
            elapsed_s=round(elapsed, 4),
            observed_eps=round(done / elapsed),
            late_by_50ms=late,
            peak_lag_ms=round(max_delay * 1000, 1),
            met_pacing=elapsed <= seconds and not late,
        )
    finally:
        if store:
            store.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--eps", type=int, default=10000)
    parser.add_argument("--seconds", type=int, default=3)
    parser.add_argument("--pipeline", action="store_true")
    parser.add_argument(
        "--mixed", action="store_true", help="mix normal process, IO, network and resource observations"
    )
    args = parser.parse_args()
    print(json.dumps(benchmark(args.eps, args.seconds, args.pipeline, args.mixed), indent=2))
