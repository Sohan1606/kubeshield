"""Explicit run modes. Refuse ambiguous combinations rather than degrading to demo."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
Role = Literal["viewer", "analyst", "admin"]
PROTECTED = {"kube-system", "kube-public", "kube-node-lease", "kubeshield-system", "default"}


def yes(key: str) -> bool:
    v = os.getenv(key, "false").lower()
    if v not in ("true", "false", "1", "0"):
        raise ValueError(f"invalid {key}")
    return v in ("true", "1")


def names(key: str) -> frozenset[str]:
    return frozenset(x.strip() for x in os.getenv(key, "").split(",") if x.strip())


@dataclass(frozen=True, slots=True, repr=False)
class Settings:
    mode: str = "cluster"
    service: str = "gateway"
    db_url: str = ""
    redis_url: str = ""
    namespace: str = "kubeshield-system"
    origin: str = ""
    issuer: str = ""
    audience: str = "kubeshield"
    public_key: str = ""
    identities: dict[str, Role] = field(default_factory=dict)
    allow_ns: frozenset[str] = frozenset()
    enforce: bool = False
    max_tier: int = 1
    allow_cordon: bool = False
    allow_block: bool = False
    trusted_proxies: frozenset[str] = frozenset()
    admission: bool = False
    rules: Path = ROOT / "rules"
    models: Path = ROOT / "detection-engine/app/models"
    deep: bool = False
    tls: Path = Path("/etc/kubeshield/tls")
    learn: int = 1800
    shards: int = 16
    max_backlog: int = 50000
    static: Path = ROOT / "dashboard/dist"
    evidence: Path = Path("/var/lib/kubeshield/evidence")
    bucket: str = ""
    endpoint: str = ""
    notify: str = ""
    capture_logs: bool = False
    trusted_api: frozenset[str] = frozenset()
    shell_allow: frozenset[str] = frozenset()
    simulator: bool = False
    retention_days: int = 7

    @property
    def demo(self) -> bool:
        return self.mode == "demo"

    @classmethod
    def env(cls, service: str | None = None) -> Settings:
        g = os.getenv
        mode = g("KS_MODE", "cluster")
        demo = mode == "demo"
        public = g("JWT_PUBLIC_KEY_FILE", "")
        settings = cls(
            mode=mode,
            service=service or g("KS_SERVICE", "gateway"),
            db_url=g("DATABASE_URL", "sqlite:////tmp/kubeshield-demo.db" if demo else ""),
            redis_url=g("REDIS_URL", ""),
            namespace=g("KS_NAMESPACE", "kubeshield-system"),
            origin=g("PUBLIC_ORIGIN", "").rstrip("/"),
            issuer=g("JWT_ISSUER", ""),
            audience=g("JWT_AUDIENCE", "kubeshield"),
            public_key=Path(public).read_text() if public else "",
            identities=json.loads(g("KS_IDENTITIES", "{}")),
            allow_ns=names("KS_ALLOW_NAMESPACES"),
            enforce=yes("KS_ENFORCE"),
            max_tier=int(g("KS_MAX_TIER", "1")),
            allow_cordon=yes("KS_ALLOW_CORDON"),
            allow_block=yes("KS_ALLOW_IMAGE_BLOCK"),
            trusted_proxies=names("KS_TRUSTED_PROXY_CIDRS"),
            admission=yes("KS_ADMISSION"),
            rules=Path(g("RULES_DIR", str(ROOT / "rules"))),
            models=Path(g("MODEL_DIR", str(ROOT / "detection-engine/app/models"))),
            deep=yes("KS_ENABLE_MODELS"),
            tls=Path(g("TLS_DIR", "/etc/kubeshield/tls")),
            learn=int(g("LEARNING_SECONDS", "1800")),
            shards=int(g("STREAM_SHARDS", "16")),
            max_backlog=int(g("STREAM_MAX_BATCHES", "50000")),
            static=Path(g("STATIC_DIR", str(ROOT / "dashboard/dist"))),
            evidence=Path(g("EVIDENCE_DIR", "/var/lib/kubeshield/evidence")),
            bucket=g("EVIDENCE_BUCKET", ""),
            endpoint=g("S3_ENDPOINT", ""),
            notify=g("INCIDENT_WEBHOOK", ""),
            capture_logs=yes("KS_CAPTURE_LOGS"),
            trusted_api=names("KS_TRUSTED_API"),
            shell_allow=names("KS_SHELL_ALLOW"),
            simulator=yes("KS_ALLOW_FIXTURES"),
            retention_days=int(g("RETENTION_DAYS", "7")),
        )
        settings.check()
        return settings

    def check(self) -> None:
        if self.mode not in ("cluster", "demo", "lab") or self.service not in {
            "gateway",
            "detector",
            "controller",
            "migrate",
        }:
            raise ValueError("unknown deployment mode")
        if (
            not 1 <= self.max_tier <= 4
            or not 1 <= self.shards <= 128
            or not 1 <= self.learn <= 604800
            or not 100 <= self.max_backlog <= 1_000_000
            or not 1 <= self.retention_days <= 365
        ):
            raise ValueError("out of range settings")
        if self.admission and not (self.enforce and self.allow_block and self.max_tier == 4):
            raise ValueError("admission requires an explicit tier-4 deployment")
        for cidr in self.trusted_proxies:
            if not ipaddress.ip_network(cidr).prefixlen:
                raise ValueError("never trust every source as a reverse proxy")
        for name in self.allow_ns | {self.namespace}:
            if len(name) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", name):
                raise ValueError("invalid namespace")
        if self.enforce and (
            self.mode != "cluster"
            or not self.allow_ns
            or self.simulator
            or self.allow_ns & (PROTECTED | {self.namespace, "ks-fixtures"})
        ):
            raise ValueError("enforcement needs non-system managed namespaces and no fixtures")
        if not isinstance(self.identities, dict) or any(
            not isinstance(k, str)
            or len(k) > 512
            or not k.startswith(("system:serviceaccount:", "oidc:"))
            or v not in ("admin", "analyst", "viewer")
            for k, v in self.identities.items()
        ):
            raise ValueError("invalid server identity policy")
        if self.demo:
            if (
                not self.db_url.startswith("sqlite:")
                or self.redis_url
                or self.notify
                or self.bucket
                or self.admission
                or self.service != "gateway"
            ):
                raise ValueError("demo is isolated from cluster services")
            return
        if not self.db_url.startswith("postgresql+psycopg://") or not self.redis_url.startswith(
            ("redis://", "rediss://")
        ):
            raise ValueError("PostgreSQL and Redis required")
        if self.service == "gateway" and (
            not self.identities or not re.fullmatch(r"https://[a-zA-Z0-9.:-]+", self.origin)
        ):
            raise ValueError("HTTPS origin and explicit subject bindings required")
        if self.service == "gateway" and self.mode == "lab" and not self.public_key:
            raise ValueError("lab requires issuer public key")
        if self.public_key and (not self.issuer or not self.audience):
            raise ValueError("issuer and audience required")
        for url in (self.notify, self.endpoint):
            if url and (
                urlsplit(url).scheme != "https"
                or not urlsplit(url).hostname
                or urlsplit(url).username is not None
            ):
                raise ValueError("outbound connections require HTTPS")
