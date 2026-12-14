"""Train offline on reviewed NORMAL events only. Synthetic artifacts are opt-in."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import torch
from torch import nn
from torch.nn import functional as F

from app.detectors.behavioral_analyzer import CONTEXT, NODES, adjacency, propagation
from app.profiler.profile_builder import INDEX
from kscore.events import CALLS

from .data import dataset, edges, windows


class Sequence(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.embed = nn.Embedding(len(CALLS), 10)
        self.rnn = nn.LSTM(10, 24, batch_first=True)
        self.head = nn.Linear(24, len(CALLS))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        y, _ = self.rnn(self.embed(x))
        return self.head(y[:, -1])


class VAE(nn.Module):
    def __init__(self, width: int) -> None:
        super().__init__()
        self.enc = nn.Linear(width, 24)
        self.mu = nn.Linear(24, 6)
        self.lv = nn.Linear(24, 6)
        self.dec = nn.Linear(6, 24)
        self.out = nn.Linear(24, width)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        h = self.enc(x).tanh()
        mu, lv = self.mu(h), self.lv(h).clamp(-8, 8)
        z = mu + torch.randn_like(mu) * (0.5 * lv).exp() if self.training else mu
        return self.out(self.dec(z).tanh()), -0.5 * (1 + lv - mu.square() - lv.exp()).mean()


class GNN(nn.Module):
    """Two graph convolutions and a directed bilinear edge decoder."""

    def __init__(self, a: np.ndarray) -> None:
        super().__init__()
        self.register_buffer("graph", torch.tensor(propagation(a)))
        self.first = nn.Linear(len(a), 24)
        self.second = nn.Linear(24, 12)
        self.relation = nn.Parameter(torch.randn(12, 12) * 0.1)

    def forward(self) -> torch.Tensor:
        a = self.graph
        z = self.second(a @ self.first(a).tanh())
        return z @ self.relation @ z.T


def train(kind: str, source: Path | None, out: Path, epochs: int) -> None:
    torch.manual_seed(19)
    torch.set_num_threads(1)
    groups = dataset(source)
    nodes = []
    model: nn.Module
    if kind == "lstm":
        seqs = [[INDEX[e.event_type] for e in g] for g in groups]
        rows = [a[i - CONTEXT : i + 1] for a in seqs for i in range(CONTEXT, len(a))]
        if len(rows) < 32:
            raise ValueError("not enough sequences")
        seq = torch.tensor(rows, dtype=torch.long)
        model = Sequence()
    elif kind == "vae":
        x = torch.tensor(windows(groups), dtype=torch.float32)
        model = VAE(x.shape[1])
    else:
        pairs = edges(groups, source is None)
        nodes = sorted({v for edge in pairs for v in edge})
        if not 2 <= len(nodes) <= NODES:
            raise ValueError("scope training set to 2–96 endpoints per trust domain")
        a = adjacency(pairs, nodes)
        target = torch.tensor(a)
        model = GNN(a)
    opt = torch.optim.Adam(model.parameters(), lr=0.018)
    for _ in range(epochs):
        opt.zero_grad()
        if kind == "lstm":
            batch = seq[torch.randint(len(seq), (min(256, len(seq)),))]
            loss = F.cross_entropy(model(batch[:, :-1]), batch[:, -1])
        elif kind == "vae":
            y, kl = model(x)
            loss = F.mse_loss(y, x) + 0.0004 * kl
        else:
            loss = F.binary_cross_entropy_with_logits(model(), target, pos_weight=torch.tensor(3.0))
        if not torch.isfinite(loss):
            raise ValueError("unstable training")
        loss.backward()
        nn.utils.clip_grad_norm_(model.parameters(), 2)
        opt.step()
    model.eval()
    with torch.no_grad():
        if kind == "lstm":
            p = model(seq[:, :-1]).softmax(1).gather(1, seq[:, -1:])
            limit = max(0.0001, float(p.quantile(0.01)) * 0.45)
        elif kind == "vae":
            limit = max(0.00015, float((model(x)[0] - x).square().mean(1).quantile(0.99)) * 1.6)
        else:
            limit = 0.25
    out.mkdir(parents=True, exist_ok=True)
    file = out / f"{kind}.npz"
    np.savez_compressed(file, limit=limit, **{k: v.numpy() for k, v in model.state_dict().items()})
    manifest = {
        "calls": CALLS,
        "nodes": nodes,
        "synthetic": source is None,
        "epochs": epochs,
        "sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
        "limit": limit,
    }
    file.with_suffix(".json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(kind, round(float(loss.detach()), 6), "threshold", round(limit, 6))


def main(kind: str = "all") -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--input", type=Path)
    p.add_argument("--epochs", type=int, default=60)
    p.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[1] / "models")
    a = p.parse_args()
    if not 1 <= a.epochs <= 10000:
        p.error("invalid epochs")
    for name in ("lstm", "vae", "gnn") if kind == "all" else (kind,):
        train(name, a.input, a.out, a.epochs)


if __name__ == "__main__":
    main()
