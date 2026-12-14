from __future__ import annotations

from uuid import uuid4

import numpy as np
import pytest
from app.detectors.anomaly_detector import anomalies, fit
from app.detectors.behavioral_analyzer import Behavior
from app.profiler.kubernetes import crd
from app.profiler.profile_builder import new_profile, normalize, observe, vector
from app.profiler.profile_comparator import drift
from app.training.data import synthetic, windows
from replay import records

from kscore.settings import Settings


def test_baseline_stops_and_resources() -> None:
    event = records("sensitive-file", 100)[0].model_copy(
        update={"event_type": "resource", "path": "", "cpu": 0.1, "io": 3, "memory": 6000000}
    )
    profile = new_profile(event, 1, 10)
    rt = {}
    for i in range(10):
        observe(profile, event.model_copy(update={"timestamp": 100 + i}), rt)
    spike = event.model_copy(update={"cpu": 3.0, "memory": 56000000, "io": 50000, "timestamp": 111})
    x, learning = observe(profile, spike, rt)
    assert not learning
    assert (
        profile["profile_data"]["baseline"]["samples"] == 10 and len(anomalies(spike, profile, x)) == 3
    )
    out = records("shell-in-container", 112)[0]
    observe(profile, out, rt)
    drift(profile)
    data = profile["profile_data"]
    assert data["drift"]["processes"]["added"] and not data["baseline"]["processes"]
    body = crd(profile, "kubeshield-system")
    assert body["apiVersion"] == "kubeshield.ai/v1" and "normal_windows" not in body["spec"]["profile"]
    assert normalize("/proc/123/status") == "/proc/{id}/status"


def test_learning_excludes_rules(engine) -> None:
    ev = records("shell-in-container")[0]
    engine.ingest([ev], "demo")
    assert engine.store.profile(ev.key)["profile_data"]["baseline"]["samples"] == 0


def test_frozen_sklearn_and_feature_shape() -> None:
    events = synthetic(600)
    normal = windows([events])
    x = np.asarray(normal, dtype=np.float32)
    forest, svm = fit("example", x.tobytes())
    assert len(forest.estimators_) == 48
    assert svm.decision_function([[1.0, 1.0, 1.0, 1.0, 1.0]])[0] < 0
    p = new_profile(events[0], 1, 550)
    rt = {}
    for e in events:
        observe(p, e, rt)
    signals = anomalies(events[-1], p, [1.0] * len(normal[0]))
    assert "one-class-svm" in {s.engine for s in signals}
    assert x.shape[1] == len(vector([])) and len(rt["window"]) == 32


def test_deep_models_require_approval_and_compute(cfg: Settings) -> None:
    with pytest.raises(ValueError):
        Behavior(cfg.models, True)
    model = Behavior(cfg.models, True, allow_synthetic=True)
    assert model.link("shop/checkout", "data/db") > model.link("shop/checkout", "ops/worker")
    assert 0 <= model.probability([0, 2, 3] * 4, 2) <= 1
    assert model.error([1.0] * len(vector([]))) > model.error(windows([synthetic(200)])[0])
    event = records("remote-service")[0].model_copy(update={"peer": "unseen/node"})
    out = model.detect(
        event, {"window": [event.compact()] * 16}, [1.0] * len(vector([])), {"connections": {}}
    )
    assert {"vae", "gnn"} <= {s.engine for s in out}


def test_revision_isolation(engine) -> None:
    event = records("mining-traffic")[0]
    e2 = event.model_copy(update={"id": uuid4(), "revision": "release-2", "image": "fixture:v2"})
    engine.ingest([event], "demo")
    engine.ingest([e2], "demo")
    assert engine.store.profile(e2.key)["version"] == 2
    assert engine.store.profile(event.key)["version"] == 1
    assert engine.store.profile(e2.key)["profile_data"]["revision_drift"]


def test_numeric_model_export_with_cpu_when_installed(tmp_path) -> None:
    """Optional offline training smoke test. The serving images do not need Torch."""
    pytest.importorskip("torch")
    from app.training.train import train

    for kind in ("lstm", "vae", "gnn"):
        train(kind, None, tmp_path, 1)
    behavior = Behavior(tmp_path, True, allow_synthetic=True)
    assert np.isfinite(behavior.error(windows([synthetic(200)])[0]))
    with pytest.raises(ValueError):
        Behavior(tmp_path, True)


def test_revision_boundaries_survive_mixed_batch(engine) -> None:
    a = records("shell-in-container")[0]
    b = a.model_copy(update={"id": uuid4(), "revision": "trial-a", "image": "fixture.invalid/web:2"})
    another = b.model_copy(update={"id": uuid4(), "revision": "trial-b"})
    engine.ingest([a, b, another], "demo")
    assert [engine.store.profile(e.key)["version"] for e in (a, b, another)] == [1, 2, 3]
    assert engine.store.profile(another.key)["profile_data"]["revision_drift"]
