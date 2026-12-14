"""Revision-local one-class models, frozen baseline distances and resource alarms."""

from __future__ import annotations

import hashlib
import math
from functools import lru_cache

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from app.profiler.profile_builder import RESOURCES, signature
from kscore.events import CALLS, Event

from .types import Signal

LOOKUP = {
    "processes": ("Unexpected process", "T1059", 4.5),
    "files": ("Unexpected file access", "T1005", 3.7),
    "connections": ("New network destination", "T1046", 4.8),
    "dns": ("New DNS suffix", "T1071.004", 2.8),
}
FLOOR = dict(cpu=0.025, memory=1024 * 1024, io=4096)


@lru_cache(maxsize=64)
def fit(identity: str, data: bytes) -> tuple:
    x = np.frombuffer(data, dtype=np.float32).reshape(-1, len(CALLS) + 15)
    forest = IsolationForest(
        n_estimators=48, max_samples="auto", contamination=0.03, n_jobs=1, random_state=17
    ).fit(x[:, : len(CALLS)])
    svm = make_pipeline(StandardScaler(), OneClassSVM(kernel="rbf", gamma="scale", nu=0.04)).fit(
        x[:, -5:]
    )
    return forest, svm


def anomalies(e: Event, profile: dict, x: list[float] | None) -> list[Signal]:
    data = profile["profile_data"]
    base = data["baseline"]
    out = []
    if not base["samples"]:
        return out
    for dim, key in signature(e).items():
        if key not in base[dim]:
            title, tech, sev = LOOKUP[dim]
            out.append(Signal(title, tech, sev, "Not in learned " + dim + ": " + key, "profile"))
    if e.event_type == "resource":
        for k in RESOURCES:
            s = base["resources"].get(k)
            if not s or s["n"] < 5:
                continue
            sigma = max(FLOOR[k], math.sqrt(max(0, s["m2"]) / (s["n"] - 1)))
            z = (getattr(e, k) - s["mean"]) / sigma
            ewma = (data["current"]["resources"][k]["ewma"] - s["ewma"]) / sigma
            if z >= 4 or ewma >= 3:
                out.append(
                    Signal(
                        f"{k.upper()} usage spike",
                        "T1496",
                        4.2,
                        f"Z-score {z:.2f} · EWMA delta {ewma:.2f}σ",
                        "statistics",
                    )
                )
    windows = data["normal_windows"]
    if x is not None and len(windows) >= 16:
        raw = np.asarray(windows, dtype=np.float32).tobytes()
        forest, svm = fit(profile["name"] + hashlib.sha256(raw).hexdigest(), raw)
        if forest.decision_function([x[: len(CALLS)]])[0] < -0.025:
            out.append(
                Signal(
                    "Syscall distribution shift",
                    "T1059",
                    3.1,
                    "Isolation Forest outlier on the latest 32 calls",
                    "isolation-forest",
                )
            )
        if sum(x[-5:]) and svm.decision_function([x[-5:]])[0] < -0.03:
            out.append(
                Signal(
                    "Network flow outlier",
                    "T1046",
                    4.1,
                    "One-Class SVM outside the normal flow envelope",
                    "one-class-svm",
                )
            )
    return out
