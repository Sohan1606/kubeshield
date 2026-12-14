"""Bounded, JSON-serializable per-revision baseline and rolling observation state."""

from __future__ import annotations

import math
import re
from collections import Counter
from functools import lru_cache
from ipaddress import ip_address
from typing import Any

from kscore.events import CALLS, Event

WINDOW = 32
STRIDE = 8
RESOURCES = ("cpu", "memory", "io")
DIMENSIONS = ("processes", "files", "connections", "dns")
FILE_CALLS = {"open", "openat", "read", "write", "delete", "chmod", "create", "execve"}
NETWORK = {"connect", "sendto", "sendmsg", "accept", "flow", "dns"}
INDEX = {k: i for i, k in enumerate(CALLS)}


@lru_cache(maxsize=4096)
def normalize(path: str) -> str:
    # Replace ephemeral segments, not arbitrary substrings or sensitive basenames.
    return re.sub(r"(?<=/)(?:\d{3,}|[a-f0-9]{24,}|[a-f0-9-]{36})(?=/|$)", "{id}", path)[:256]


def signature(e: Event) -> dict[str, str]:
    items = {}
    if e.event_type in ("execve", "exec") and e.process:
        items["processes"] = f"{e.actor or 'init'} → {e.process}"
    if e.path and e.event_type in FILE_CALLS:
        items["files"] = f"{e.mode} {normalize(e.path)}"
    if e.target and e.event_type in NETWORK:
        items["connections"] = f"{e.target}:{e.port}"
    if e.dns:
        items["dns"] = e.dns.lower().rstrip(".")
    return items


def blank() -> dict:
    return {
        **{d: {} for d in DIMENSIONS},
        "syscalls": {},
        "resources": {},
        "samples": 0,
        "truncated": False,
    }


def new_profile(e: Event, version: int, seconds: int = 1800) -> dict:
    return dict(
        name=e.key,
        workload_name=e.workload,
        namespace=e.namespace,
        container=e.container,
        revision=e.revision,
        version=version,
        created_at=e.timestamp,
        updated_at=e.timestamp,
        profile_data={
            "image": e.image,
            "learning_until": e.timestamp + seconds,
            "status": "learning",
            "baseline": blank(),
            "current": blank(),
            "anomaly": 0,
            "history": [],
            "normal_windows": [],
            "drift": {},
            "revision_drift": {},
            "last_crd": 0,
        },
    )


def update(target: dict, e: Event, items: dict[str, str]) -> None:
    target["samples"] += 1
    counts = target["syscalls"]
    counts[e.event_type] = counts.get(e.event_type, 0) + 1
    for dim, key in items.items():
        seen = target[dim]
        if len(seen) < 160 or key in seen:
            seen[key] = seen.get(key, 0) + 1
        else:
            target["truncated"] = True
    if e.event_type == "resource":
        for k in RESOURCES:
            s = target["resources"].setdefault(k, {"n": 0, "mean": 0.0, "m2": 0.0, "ewma": 0.0})
            x = getattr(e, k)
            delta = x - s["mean"]
            s["n"] += 1
            s["mean"] += delta / s["n"]
            s["m2"] += delta * (x - s["mean"])
            s["ewma"] = x if s["n"] == 1 else 0.2 * x + 0.8 * s["ewma"]


@lru_cache(maxsize=128)
def entropy(data: str) -> float:
    # File-name entropy is a metadata proxy. The sensor never reads file contents.
    return (
        -sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values())
        if data
        else 0.0
    )


@lru_cache(maxsize=2048)
def non_private(address: str) -> bool:
    return not ip_address(address).is_private


def vector(rows: list[dict]) -> list[float]:
    calls = [r["event_type"] for r in rows]
    n = max(len(rows), 1)
    counts = Counter(calls)
    h = [0.0] * 8
    for a, b in zip(calls, calls[1:], strict=False):
        h[(INDEX[a] * 31 + INDEX[b]) % len(h)] += 1 / n
    flows = [r for r in rows if r.get("remote") or r.get("peer")]
    names = [r["path"] for r in rows if r.get("path")]
    parents = {r["pid"]: r["ppid"] for r in rows if r.get("pid")}
    depth = 0
    for pid in parents:
        visited = set()
        while pid in parents and pid not in visited:
            visited.add(pid)
            pid = parents[pid]
        depth = max(depth, len(visited))
    external = sum(1 for r in flows if r.get("remote") and non_private(r["remote"]))
    return (
        [counts[k] / n for k in CALLS]
        + h
        + [
            depth / n,
            entropy("".join(names)) / 8,
            len(flows) / n,
            len({r.get("port") for r in flows}) / n,
            len({r.get("remote") or r.get("peer") for r in flows}) / n,
            external / n,
            sum(bool(r.get("dns")) for r in rows) / n,
        ]
    )


def observe(
    profile: dict, e: Event, rt: dict, tainted: bool = False
) -> tuple[list[float] | None, bool]:
    """Each runtime belongs to a single pod UID and container instance, not a label."""
    data = profile["profile_data"]
    profile["updated_at"] = max(profile["updated_at"], e.timestamp)
    if profile["updated_at"] >= data["learning_until"]:
        data["status"] = "monitoring"
    learning = data["status"] == "learning"
    if data["current"]["samples"] >= 512:
        data["current"] = blank()
    items = signature(e)
    update(data["current"], e, items)
    if learning and not tainted:
        update(data["baseline"], e, items)
    rt["seen"] = rt.get("seen", 0) + 1
    if tainted:
        rt["tainted_until"] = rt["seen"] + WINDOW
    window = rt.setdefault("window", [])
    window.append(e.compact())
    del window[:-WINDOW]
    x = None
    if len(window) == WINDOW and rt["seen"] % STRIDE == 0:
        x = vector(window)
        if learning and rt["seen"] >= rt.get("tainted_until", 0):
            data["normal_windows"].append([round(v, 5) for v in x])
            del data["normal_windows"][:-128]
    return x, learning


def score(profile: dict, score: float, ts: float) -> None:
    d = profile["profile_data"]
    history = d["history"]
    value = round(min(1, max(0, score)), 3)
    if not history or ts - history[-1]["time"] >= 60:
        history.append(dict(time=ts, score=value))
    else:
        history[-1]["score"] = max(value, history[-1]["score"])
    del history[:-96]
    d["anomaly"] = history[-1]["score"]


def public(profile: dict) -> dict[str, Any]:
    return {
        **profile,
        "profile_data": {
            k: v for k, v in profile["profile_data"].items() if k not in ("normal_windows", "last_crd")
        },
    }
