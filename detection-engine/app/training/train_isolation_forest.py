"""Persist safe numeric training windows rather than a deserializable pickle."""

import argparse
from pathlib import Path

import numpy as np

from app.detectors.anomaly_detector import fit
from kscore.events import CALLS

from .data import dataset, windows


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--input", type=Path)
    p.add_argument(
        "--out", type=Path, default=Path(__file__).resolve().parents[1] / "models" / "reference.npz"
    )
    args = p.parse_args()
    x = np.asarray(windows(dataset(args.input)), dtype=np.float32)[-128:]
    forest, svm = fit("reference", x.tobytes())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        args.out,
        windows=x,
        synthetic=args.input is None,
        forest=forest.decision_function(x[:, : len(CALLS)]),
        svm=svm.decision_function(x[:, -5:]),
    )
    print("fit Isolation Forest and One-Class SVM on", len(x), "windows")


if __name__ == "__main__":
    main()
