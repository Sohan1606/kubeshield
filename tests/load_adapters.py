"""Isolated, paced integration benchmark. Refuses external targets and requires
local non-root PostgreSQL/Redis executables. This is NOT a cluster benchmark.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Iterator
from uuid import UUID

import grpc
from app.demo import normal
from app.ingestion import telemetry_pb2 as pb
from app.ingestion import telemetry_pb2_grpc as rpc
from app.ingestion.server import Receiver
from app.pipeline import Engine
from sqlalchemy import create_engine, func, select, text
from test_live_adapters import databases

from kscore import schema
from kscore.migrate import prepare_schema
from kscore.settings import Settings
from kscore.store import Store
from kscore.streams import Streams
from scripts.bootstrap import bundle


@contextmanager
def channel_for(cfg: Settings, stream: Streams) -> Iterator[grpc.Channel]:
    material = bundle(cfg.namespace, False)
    detector = material["kubeshield-detector-tls"]
    sensor = material["kubeshield-agent-tls"]
    server = grpc.server(ThreadPoolExecutor(max_workers=2))
    rpc.add_TelemetryServicer_to_server(Receiver(cfg, stream), server)
    tls = grpc.ssl_server_credentials(
        [(detector["tls.key"].encode(), detector["tls.crt"].encode())],
        detector["ca.crt"].encode(),
        require_client_auth=True,
    )
    port = server.add_secure_port("127.0.0.1:0", tls)
    server.start()
    try:
        client = grpc.ssl_channel_credentials(
            *(sensor[k].encode() for k in ("ca.crt", "tls.key", "tls.crt"))
        )
        with grpc.secure_channel(
            f"127.0.0.1:{port}", client, options=[("grpc.ssl_target_name_override", "detection-engine")]
        ) as channel:
            grpc.channel_ready_future(channel).result(timeout=6)
            yield channel
    finally:
        server.stop(0).wait(5)


def measure(store: Store, eps: int, seconds: int) -> dict:
    cfg = store.cfg
    stream = Streams(cfg, store.redis)
    engine = Engine(cfg, store)
    count = eps * seconds
    batch = 100
    patterns = normal(0, time.time())
    produced = threading.Event()
    committed = 0
    lag = 0.0
    late = 0

    def ingest(rows: list, source: str) -> None:
        nonlocal committed, lag, late
        engine.ingest(rows, source)
        committed += len(rows)
        seconds_late = time.monotonic() - start - committed / eps
        lag = max(lag, seconds_late)
        if seconds_late > 0.05:
            late += len(rows)

    def drain() -> None:
        while True:
            if time.monotonic() - start > max(65, seconds * 10):
                raise TimeoutError("drain deadline")
            if not stream.consume_one(0, ingest):
                if produced.is_set() and not store.redis.xlen(stream.keys[0]):
                    return
                time.sleep(0.002)

    def frames() -> Iterator[pb.Batch]:
        for off in range(0, count, batch):
            wait = start + off / eps - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            yield pb.Batch(
                id=str(UUID(int=off)),
                json=[
                    patterns[i % len(patterns)]
                    .model_copy(update={"id": UUID(int=i), "timestamp": epoch + i / eps})
                    .model_dump_json(exclude_defaults=True)
                    .encode()
                    for i in range(off, min(off + batch, count))
                ],
            )

    acknowledged = 0
    with channel_for(cfg, stream) as channel, ThreadPoolExecutor(max_workers=1) as pool:
        stub = rpc.TelemetryStub(channel)
        epoch = time.time()
        start = time.monotonic()
        consumer = pool.submit(drain)
        try:
            for ack in stub.Stream(frames(), timeout=max(60, seconds * 8)):
                if ack.id != str(UUID(int=acknowledged)) or ack.accepted != min(
                    batch, count - acknowledged
                ):
                    raise RuntimeError("receipt mismatch")
                acknowledged += ack.accepted
            enqueue_time = time.monotonic() - start
            pending = store.redis.xlen(stream.keys[0])
        finally:
            produced.set()
        consumer.result(timeout=max(65, seconds * 10))
        elapsed = time.monotonic() - start
    with store.tx() as c:
        actual = c.scalar(select(func.count()).select_from(schema.events))
    assert committed == count == actual == acknowledged and not store.redis.xlen("ks:dead")
    return {
        "mode": "mTLS-gRPC/Redis/one-worker/PostgreSQL",
        "pattern": "mixed-normal",
        "target_eps": eps,
        "records": actual,
        "acknowledged": acknowledged,
        "enqueue_s": round(enqueue_time, 4),
        "pending_batches_at_last_receipt": pending,
        "elapsed_s": round(elapsed, 4),
        "observed_eps": round(actual / elapsed),
        "late_by_50ms": late,
        "peak_commit_lag_ms": round(1000 * lag, 1),
        "met_pacing": elapsed <= seconds and not late,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seconds", type=int, default=3)
    p.add_argument("--eps", type=int, default=10000)
    p.add_argument(
        "--timescale",
        action="store_true",
        help="require local TimescaleDB extension, normal fsync and Redis AOF",
    )
    args = p.parse_args()
    if not (1 <= args.seconds <= 10 and 100 <= args.eps <= 25000):
        p.error("use 1–10s and 100–25,000 EPS")
    if (
        os.name != "posix"
        or os.geteuid() == 0
        or not all(shutil.which(tool) for tool in ("pg_ctl", "initdb", "redis-server"))
    ):
        p.error("requires non-root POSIX with PostgreSQL + Redis on PATH")
    with databases(timescale=args.timescale) as (dsn, unix):
        owner = create_engine(dsn)
        with owner.begin() as c:
            c.execute(text("create role ks_runtime login"))
        prepare_schema(owner, args.timescale)
        owner.dispose()
        # Private sockets only. No environment-supplied credentials or servers.
        cfg = Settings(
            mode="lab",
            service="detector",
            db_url=dsn.replace("test_owner", "ks_runtime"),
            redis_url=unix,
            shards=1,
        )
        store = Store(cfg)
        try:
            store.prepare()
            result = measure(store, args.eps, args.seconds)
            if args.timescale:
                result["mode"] = "mTLS-gRPC/Redis-AOF/one-worker/TimescaleDB"
                with store.tx() as c:
                    result["extension"] = c.scalar(
                        text("SELECT extversion FROM pg_extension WHERE extname='timescaledb'")
                    )
                    assert c.scalar(text("SHOW fsync")) == "on"
                    assert c.scalar(
                        text(
                            "SELECT count(*) FROM timescaledb_information.chunks WHERE hypertable_name = 'events'"
                        )
                    )
            print(json.dumps(result, indent=2))
        finally:
            store.close()


if __name__ == "__main__":
    main()
