"""Bounded snapshots. No pod exec, secret mounts, raw request bodies or env."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from kscore.settings import Settings
from kscore.telemetry import tracer

SECRET = re.compile(
    r"(?i)(?:bearer\s+[^\s]+|(?:password|secret|token|authorization|api[-_]?key)\s*[=:]\s*\S+|eyJ[\w-]+\.[\w-]+\.[\w-]+)"
)


def snapshot(t: dict, logs: str = "") -> dict:
    chain = t["chain"][-32:]
    return {
        "threat": t["id"],
        "at": t["timestamp"],
        "pod": {k: v for k, v in t["pod_info"].items() if k != "labels"},
        "technique": t["technique"],
        "signals": t["signals"],
        "process_tree": [
            {"pid": e["pid"], "ppid": e["ppid"], "name": e["process"], "parent": e["parent"]}
            for e in chain
        ],
        "network": [
            {"to": e["remote"], "peer": e["peer"], "port": e["port"], "protocol": e["protocol"]}
            for e in chain
            if e.get("remote") or e.get("peer")
        ],
        "events": chain,
        "logs": SECRET.sub("[REDACTED]", logs[:16384]),
    }


def save(cfg: Settings, job_id: str, data: dict) -> dict:
    from uuid import UUID

    name = str(UUID(job_id)) + ".json"
    body = json.dumps(data, separators=(",", ":"), sort_keys=True).encode()
    checksum = hashlib.sha256(body).hexdigest()
    directory = cfg.evidence
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = directory / name
    with tracer.start_as_current_span("evidence.persist"):
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
                tmp = Path(f.name)
                os.fchmod(f.fileno(), 0o600)
                f.write(body)
                f.flush()
                os.fsync(f.fileno())
            # Never replace earlier evidence, even on a delivery retry.
            try:
                os.link(tmp, dest)
            except FileExistsError:
                if hashlib.sha256(dest.read_bytes()).hexdigest() != checksum:
                    raise ValueError("evidence conflict") from None
            fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
        if cfg.bucket:
            import boto3
            from botocore.config import Config

            s3 = boto3.client(
                "s3",
                endpoint_url=cfg.endpoint or None,
                config=Config(connect_timeout=3, read_timeout=6, retries={"total_max_attempts": 1}),
            )
            key = "evidence/" + name
            try:
                s3.put_object(
                    Bucket=cfg.bucket,
                    Key=key,
                    Body=body,
                    ContentType="application/json",
                    IfNoneMatch="*",
                    ServerSideEncryption="AES256",
                    Metadata={"sha256": checksum},
                )
            except Exception:
                head = s3.head_object(Bucket=cfg.bucket, Key=key)
                if head["Metadata"].get("sha256") != checksum:
                    raise
    return {"evidence": name, "sha256": checksum, "object_store": bool(cfg.bucket)}
