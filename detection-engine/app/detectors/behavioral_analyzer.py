"""Small CPU inference runtime. Trained PyTorch weights are exported as plain
numeric arrays; inference never loads a pickled Python object or arbitrary code.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

import numpy as np

from app.profiler.profile_builder import INDEX, NETWORK
from kscore.events import CALLS, Event

from .types import Signal

CONTEXT = 12
NODES = 96


def sigmoid(x: np.ndarray) -> np.ndarray:
    return 1 / (1 + np.exp(-np.clip(x, -40, 40)))


def adjacency(edges: list[tuple[str, str]], nodes: list[str]) -> np.ndarray:
    ix = {v: k for k, v in enumerate(nodes)}
    a = np.zeros((len(ix), len(ix)), np.float32)
    for s, d in edges:
        if s in ix and d in ix:
            a[ix[s], ix[d]] = 1
    return a


def propagation(a: np.ndarray) -> np.ndarray:
    a = np.maximum(a, a.T) + np.eye(len(a), dtype=np.float32)
    d = np.power(a.sum(1), -0.5)
    return a * d[:, None] * d[None, :]


class Behavior:
    def __init__(self, path: Path, enabled: bool = False, *, allow_synthetic: bool = False) -> None:
        self.weights: dict[str, dict[str, np.ndarray]] = {}
        self.nodes: list[str] = []
        if not enabled:
            return
        for kind in ("lstm", "vae", "gnn"):
            f = path / f"{kind}.npz"
            spec = f.with_suffix(".json")
            if spec.stat().st_size > 65536 or f.stat().st_size > 8_000_000:
                raise ValueError("Invalid model artifact")
            manifest = json.loads(spec.read_text())
            # Hash and decode the same bytes even if a volume is rotated mid-load.
            body = f.read_bytes()
            if manifest["sha256"] != hashlib.sha256(body).hexdigest() or manifest["calls"] != list(
                CALLS
            ):
                raise ValueError("Invalid model artifact")
            if manifest["synthetic"] and not allow_synthetic:
                raise ValueError("Refusing fixture weights for real telemetry")
            with zipfile.ZipFile(io.BytesIO(body)) as archive:
                items = archive.infolist()
                if (
                    len(items) > 32
                    or len({i.filename for i in items}) != len(items)
                    or any(not i.filename.endswith(".npy") for i in items)
                    or sum(i.file_size for i in items) > 16_000_000
                ):
                    raise ValueError("Invalid numeric model archive")
            with np.load(io.BytesIO(body), allow_pickle=False) as artifact:
                weights = {k: artifact[k] for k in artifact.files}
            if not all(np.all(np.isfinite(v)) for v in weights.values()):
                raise ValueError("Non-finite weights")
            self.weights[kind] = weights
            if kind == "gnn":
                self.nodes = manifest["nodes"]

    def probability(self, history: list[int], actual: int) -> float:
        w = self.weights["lstm"]
        h = np.zeros(w["rnn.weight_hh_l0"].shape[1], np.float32)
        c = h.copy()
        for k in history[-CONTEXT:]:
            gates = (
                w["rnn.weight_ih_l0"] @ w["embed.weight"][k]
                + w["rnn.weight_hh_l0"] @ h
                + w["rnn.bias_ih_l0"]
                + w["rnn.bias_hh_l0"]
            )
            i, f, g, o = np.split(gates, 4)
            c = sigmoid(f) * c + sigmoid(i) * np.tanh(g)
            h = sigmoid(o) * np.tanh(c)
        scores = w["head.weight"] @ h + w["head.bias"]
        p = np.exp(scores - scores.max())
        return float(p[actual] / p.sum())

    def error(self, x: list[float]) -> float:
        w = self.weights["vae"]
        v = np.asarray(x, dtype=np.float32)

        def layer(k: str, t: np.ndarray) -> np.ndarray:
            return w[k + ".weight"] @ t + w[k + ".bias"]

        mean = layer("mu", np.tanh(layer("enc", v)))
        y = layer("out", np.tanh(layer("dec", mean)))
        return float(np.square(v - y).mean())

    def link(self, source: str, target: str) -> float:
        if source not in self.nodes or target not in self.nodes:
            return 0.0
        w = self.weights["gnn"]
        a = w["graph"]
        z = (
            a @ np.tanh(a @ w["first.weight"].T + w["first.bias"]) @ w["second.weight"].T
            + w["second.bias"]
        )
        return float(sigmoid(z[self.nodes.index(source)] @ w["relation"] @ z[self.nodes.index(target)]))

    def detect(self, e: Event, rt: dict, x: list[float] | None, base: dict) -> list[Signal]:
        out = []
        if not self.weights:
            return out
        rows = rt["window"]
        if len(rows) > CONTEXT:
            p = self.probability([INDEX[r["event_type"]] for r in rows[:-1]], INDEX[e.event_type])
            if p < float(self.weights["lstm"]["limit"]):
                out.append(
                    Signal(
                        "Unexpected syscall sequence",
                        "T1059",
                        3.5,
                        f"LSTM next-call probability {p:.5f}",
                        "lstm",
                    )
                )
        if x is not None:
            err = self.error(x)
            if err > float(self.weights["vae"]["limit"]):
                out.append(
                    Signal(
                        "Behavior reconstruction outlier",
                        "T1059",
                        3.3,
                        f"VAE mean squared error {err:.5f}",
                        "vae",
                    )
                )
        if e.peer and e.event_type in NETWORK and f"{e.target}:{e.port}" not in base["connections"]:
            p = self.link(e.namespace + "/" + e.workload, e.peer)
            if p < float(self.weights["gnn"]["limit"]):
                out.append(
                    Signal(
                        "Unexpected lateral edge",
                        "T1021",
                        5.6,
                        f"Graph link likelihood {p:.3f} (0 for unseen endpoints)",
                        "gnn",
                    )
                )
        return out
