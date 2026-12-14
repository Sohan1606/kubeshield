"""An isolated training environment. It never connects to a kubeconfig or live DB."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import random
import time
from itertools import cycle
from uuid import uuid4

from responder import process
from state_tracker import Policy

from app.pipeline import Engine
from kscore.events import Event
from kscore.telemetry import FAILURES

WORK = [
    ("payments", "payment-api"),
    ("production", "checkout"),
    ("production", "api-gateway"),
    ("platform", "auth-service"),
    ("data", "redis-cache"),
    ("monitoring", "log-forwarder"),
    ("data", "inventory-db"),
    ("production", "cart-service"),
    ("platform", "event-bus"),
    ("payments", "ledger"),
    ("monitoring", "collector"),
    ("production", "storefront"),
    ("data", "catalog"),
    ("platform", "ingress"),
    ("production", "orders-worker"),
    ("payments", "billing"),
]
TOKENS = ("h7k2p", "r9x4v", "m5nj2", "c2x8f", "d4w6r", "v4t7b")
LOG = logging.getLogger("demo")


def event(index: int, ts: float, kind: str, **kwargs) -> Event:
    ns, name = WORK[index % len(WORK)]
    pod = f"{name}-{hashlib.sha256(name.encode()).hexdigest()[:8]}-{TOKENS[index // len(WORK) % len(TOKENS)]}"
    props = dict(
        id=uuid4(),
        timestamp=ts,
        # Spread replicas over workers so the synthetic inventory demonstrates
        # the difference between deployment scope and shared-node occupancy.
        node=f"worker-{(index + 5 * (index // len(WORK))) % 16 + 1:02}",
        namespace=ns,
        pod=pod,
        pod_uid="demo-" + pod,
        workload=name,
        container="app",
        container_id=hashlib.sha256(pod.encode()).hexdigest(),
        image=f"registry.example/{name}:2.4.1",
        revision="v2.4.1",
        service_account=name,
        labels={"app": name, "tier": "production"},
        event_type=kind,
        pid=20 + index,
        ppid=1,
        uid=10001,
        comm="server",
        parent="init",
    )
    props.update(kwargs)
    return Event(**props)


def normal(index: int, ts: float) -> list[Event]:
    dst = WORK[(index + 1) % len(WORK)]
    peer = "/".join(dst)
    return [
        event(index, ts, "exec"),
        event(index, ts + 0.1, "openat", path="/app/config.yaml"),
        event(index, ts + 0.2, "read", path="/app/config.yaml"),
        event(
            index,
            ts + 0.3,
            "connect",
            remote=f"10.42.2.{index + 2}",
            port=443,
            peer=peer,
            protocol="tcp",
        ),
        event(index, ts + 0.4, "sendmsg"),
        event(
            index,
            ts + 0.5,
            "resource",
            cpu=0.08 + index % 4 / 50,
            memory=82500000 + index * 52000,
            io=4096,
        ),
    ]


def incident(index: int, scenario: int, ts: float) -> list[Event]:
    history = normal(index, ts - 3)[:4]

    def emit(kind: str, **kwargs) -> Event:
        return event(index, ts, kind, **kwargs)

    facts = [
        ("execve", {"path": "/bin/sh"}),
        ("openat", {"path": "/etc/shadow"}),
        ("connect", {"remote": "192.0.2.16", "port": 22, "protocol": "tcp"}),
        ("mount", {"path": "/mnt/volume"}),
        ("ptrace", {}),
        ("dns", {"dns": "mining-pool.example"}),
        ("execve", {"path": "/usr/bin/kubectl", "verb": "exec"}),
        ("capset", {}),
        ("dns", {"dns": "service.example.test"}),
        ("api", {"verb": "denied"}),
        ("execve", {"path": "/bin/bash"}),
        ("unshare", {"arg": 131072}),
    ]
    kind, extra = facts[scenario % len(facts)]
    if scenario % 12 == 10:
        history.extend([event(index, ts - 0.5, "socket"), event(index, ts - 0.3, "dup2", arg=1)])
    return history + [emit(kind, **extra)]


def seed(engine: Engine) -> None:
    if not engine.cfg.demo:
        raise ValueError("demo only")
    if engine.store.has_events():
        return
    now = time.time()
    rng = random.Random(84)
    base = now - 8 * 86400
    rows = [e for i in range(80) for e in normal(i, base + i)]
    times = sorted(
        [now - rng.uniform(26, 165) * 3600 for _ in range(52)]
        + [now - rng.uniform(0.5, 23.9) * 3600 for _ in range(47)]
    )
    for t in times:
        rows.extend(incident(rng.randrange(64), rng.randrange(12), t))
    for i, t in enumerate((1680, 1440, 1260, 1090, 900, 760, 610, 480, 357, 280, 187, 113, 64, 35, 14)):
        rows.extend(
            incident(
                (17, 6, 32, 3, 44, 27, 21, 37, 46, 24, 10, 4, 18, 49, 16)[i],
                (1, 7, 0, 2, 8, 5, 4, 2, 8, 6, 4, 1, 0, 5, 10)[i],
                now - t,
            )
        )
    rows.extend(e for i in range(80) for e in normal(i, now - 10 - i % 3))
    with engine.store.bootstrap():
        engine.ingest(sorted(rows, key=lambda e: e.timestamp), "demo")
        while process(engine.store, engine.cfg, Policy()):
            pass
        engine.store.seed_history(now - 1780)


async def play(engine: Engine) -> None:
    scenarios = cycle([0, 4, 5, 2, 8, 1, 7, 6, 9, 0, 8, 10, 3])
    i = 47
    due = time.monotonic() + 32
    inventory_due = time.monotonic() + 120
    while True:
        try:
            if time.monotonic() >= inventory_due:
                # Ordinary synthetic samples keep the five-minute demo inventory
                # meaningful even when no new alert has fired for a replica.
                at = time.time() - 1
                await asyncio.to_thread(engine.ingest, [normal(j, at)[-1] for j in range(80)], "demo")
                inventory_due = time.monotonic() + 120
            if time.monotonic() >= due:
                await asyncio.to_thread(
                    engine.ingest, incident(i % 80, next(scenarios), time.time()), "demo"
                )
                i += 7
                due = time.monotonic() + 32
            while await asyncio.to_thread(process, engine.store, engine.cfg, Policy()):
                pass
        except Exception as err:
            LOG.error("training feed unavailable: %s", type(err).__name__)
            FAILURES.labels("demo").inc()
        await asyncio.sleep(1)
