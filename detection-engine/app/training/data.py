from __future__ import annotations

import random
from pathlib import Path
from uuid import uuid4

from app.profiler.profile_builder import STRIDE, WINDOW, vector
from kscore.events import Event


def synthetic(n: int = 1024) -> list[Event]:
    rng = random.Random(42)
    out = []
    for i in range(n):
        kind = ("accept", "read", "openat", "read", "connect", "sendmsg", "recvmsg", "write")[i % 8]
        if rng.random() < 0.04:
            kind = rng.choice(("read", "write", "openat"))
        remote = "10.42.0.6" if kind == "connect" else ""
        out.append(
            Event(
                id=uuid4(),
                timestamp=1740000000 + i,
                node="node-a",
                namespace="shop",
                pod="checkout-a",
                pod_uid="sandbox-a",
                workload="checkout",
                container="api",
                container_id="abc",
                image="checkout:example",
                revision="v1",
                service_account="checkout",
                event_type=kind,
                pid=6,
                ppid=1,
                comm="server",
                parent="init",
                path="/srv/index" if kind == "openat" else "",
                remote=remote,
                port=5432 if remote else 0,
                peer="data/db" if remote else "",
            )
        )
    return out


def dataset(path: Path | None) -> list[list[Event]]:
    if not path:
        return [synthetic()]
    groups: dict[tuple, list[Event]] = {}
    with path.open() as f:
        for line in f:
            e = Event.model_validate_json(line)
            groups.setdefault((e.key, e.pod_uid, e.container_id), []).append(e)
    return [sorted(g, key=lambda e: e.timestamp) for g in groups.values()]


def windows(groups: list[list[Event]]) -> list[list[float]]:
    out = []
    for g in groups:
        rows = [e.compact() for e in g]
        out.extend(vector(rows[i - WINDOW : i]) for i in range(WINDOW, len(rows) + 1, STRIDE))
    if len(out) < 16:
        raise ValueError("supply at least 16 complete normal windows")
    return out


def edges(groups: list[list[Event]], sample: bool) -> list[tuple[str, str]]:
    result = {(e.namespace + "/" + e.workload, e.peer) for g in groups for e in g if e.peer}
    if sample:
        result.update(
            [
                ("shop/gateway", "shop/checkout"),
                ("shop/checkout", "shop/payments"),
                ("shop/payments", "data/db"),
                ("ops/worker", "ops/queue"),
                ("ops/queue", "data/cache"),
                ("shop/gateway", "data/cache"),
            ]
        )
    return sorted(result)


if __name__ == "__main__":
    for item in synthetic():
        print(item.model_dump_json())
