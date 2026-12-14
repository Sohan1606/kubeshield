"""Reproducible source-only ZIP. No repository, generated secrets, dependencies or runtime data."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "kubeshield-ai"
TOP = {
    ".dockerignore",
    ".gitignore",
    ".gitattributes",
    "Dockerfile.demo",
    "LICENSE",
    "NOTICE",
    "Makefile",
    "README.md",
    "SECURITY.md",
    "AGENTS.md",
    "conftest.py",
    "docker-compose.yml",
    "pyproject.toml",
    "requirements-dev.txt",
    "requirements-dev.lock",
}
FOLDERS = {
    ".github",
    ".githooks",
    "agent",
    "attack-simulator",
    "dashboard",
    "deploy",
    "detection-engine",
    "docs",
    "kscore",
    "proto",
    "response-controller",
    "rules",
    "scripts",
    "tests",
}
SKIP = {
    ".git",
    ".cache",
    ".secrets",
    ".runtime",
    ".venv",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".idea",
    ".vscode",
    "dist",
    "node_modules",
    "build",
    "artifacts",
    "coverage",
    "__pycache__",
    "test-results",
    "playwright-report",
}
EXT = {
    ".c",
    ".h",
    ".go",
    ".mod",
    ".sum",
    ".sh",
    ".py",
    ".svg",
    ".webp",
    ".json",
    ".yaml",
    ".yml",
    ".ts",
    ".tsx",
    ".css",
    ".html",
    ".toml",
    ".tpl",
    ".txt",
    ".md",
    ".lock",
    ".npz",
    ".conf",
    ".proto",
}
NAMES = {"Dockerfile", "Makefile", "pre-commit"}


def entries() -> list[Path]:
    files = []
    for where, dirs, names in os.walk(ROOT, followlinks=False):
        folder = Path(where)
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in SKIP and (folder != ROOT or d in FOLDERS) and not (folder / d).is_symlink()
        ]
        for name in names:
            p = folder / name
            if p.is_symlink() or not p.is_file():
                continue
            if folder == ROOT and name not in TOP:
                continue
            if folder != ROOT and p.suffix not in EXT and name not in NAMES:
                continue
            if name.startswith(".env") or "kubeconfig" in name.lower() or "credential" in name.lower():
                continue
            rel = p.relative_to(ROOT)
            if p.suffix == ".npz" and rel.parts[:3] != ("detection-engine", "app", "models"):
                continue
            files.append(rel)
    return sorted(files)


def main() -> None:
    out = ROOT / "artifacts"
    out.mkdir(exist_ok=True)
    paths = entries()
    if not TOP.issubset({str(p) for p in paths}):
        raise RuntimeError("Missing project entry points or documentation")
    art = json.loads((ROOT / "docs/ARTWORK.json").read_text())
    if len(art) != 13:
        raise RuntimeError("Artwork inventory changed")
    for layer, spec in art.items():
        if not re.fullmatch("[a-z]+", layer):
            raise ValueError("layer name")
        image = Path("dashboard/public/scenery") / (layer + ".webp")
        if (
            image not in paths
            or hashlib.sha256((ROOT / image).read_bytes()).hexdigest() != spec["sha256"]
        ):
            raise ValueError("artwork checksum: " + layer)
    temp = out / (BASE + ".zip.tmp")
    dest = out / (BASE + ".zip")
    try:
        with zipfile.ZipFile(temp, "w") as archive:
            for rel in paths:
                data = (ROOT / rel).read_bytes()
                if len(data) > 10_000_000 or re.search(
                    rb"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----", data
                ):
                    raise RuntimeError(f"Review unexpected file before release: {rel}")
                info = zipfile.ZipInfo(BASE + "/" + rel.as_posix(), date_time=(2026, 1, 1, 0, 0, 0))
                info.create_system = 3
                mode = 0o755 if rel.suffix == ".sh" or rel.name == "pre-commit" else 0o644
                info.external_attr = (stat.S_IFREG | mode) << 16
                compression = (
                    zipfile.ZIP_STORED if rel.suffix in (".webp", ".npz") else zipfile.ZIP_DEFLATED
                )
                archive.writestr(info, data, compress_type=compression, compresslevel=9)
        with zipfile.ZipFile(temp) as archive:
            if archive.testzip():
                raise RuntimeError("archive integrity check failed")
        os.replace(temp, dest)
    finally:
        temp.unlink(missing_ok=True)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    (out / (dest.name + ".sha256")).write_text(f"{digest}  {dest.name}\n")
    print(f"{dest.name}: {len(paths)} entries, {dest.stat().st_size:,} bytes; SHA-256 {digest}")


if __name__ == "__main__":
    main()
