"""A bounded Falco condition subset and explicit temporal extensions. No eval,
regex from users, template expansion, shell execution or Python object loaders.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path
from typing import Callable, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from kscore.events import Event

from .types import Signal

log = logging.getLogger(__name__)
TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|!=|==|=|,|\(|\)|[A-Za-z0-9_./:@+*\-]+')
FIELDS = {
    "evt.type",
    "proc.name",
    "proc.pname",
    "proc.pid",
    "fd.name",
    "fd.rip",
    "fd.rport",
    "evt.verb",
    "evt.arg.target",
    "evt.is_read",
    "evt.executable",
    "evt.setid",
    "evt.mount_namespace",
    "user.uid",
    "dns.name",
    "fd.l4proto",
    "fd.external",
    "container.id",
    "container.image.repository",
    "container.shell_allowed",
    "k8s.api_approved",
    "k8s.ns.name",
    "k8s.pod.name",
    "k8s.sa.name",
}
PRIORITIES = {
    "EMERGENCY": 10,
    "ALERT": 9,
    "CRITICAL": 8,
    "ERROR": 6,
    "WARNING": 4,
    "NOTICE": 2.5,
    "INFORMATIONAL": 1,
    "DEBUG": 0.5,
}
Predicate = Callable[[dict[str, str]], bool]


def flag(value: bool) -> str:
    return "true" if value else "false"


@lru_cache(maxsize=2048)
def external(address: str) -> str:
    return flag(bool(address and ip_address(address).is_global))


def fields(e: Event, shell_allow: frozenset[str], api_allow: frozenset[str]) -> dict[str, str]:
    return {
        "evt.type": e.event_type,
        "proc.name": e.process,
        "proc.pname": e.actor,
        "proc.pid": str(e.pid),
        "fd.name": e.path,
        "fd.rip": e.remote,
        "fd.rport": str(e.port),
        "evt.verb": e.verb,
        "evt.arg.target": str(e.arg),
        "evt.is_read": flag(not (e.arg & 3 == 1) or e.event_type == "read"),
        "evt.executable": flag(bool(e.arg & 0o111)),
        "evt.setid": flag(bool(e.arg & 0o6000)),
        "evt.mount_namespace": flag(bool(e.arg & 0x20000) or (e.event_type == "setns" and e.arg == 0)),
        "user.uid": str(e.uid),
        "dns.name": e.dns.lower(),
        "fd.l4proto": e.protocol,
        "fd.external": external(e.remote),
        "container.id": e.container_id,
        "container.image.repository": e.image,
        "container.shell_allowed": flag(e.family in shell_allow),
        "k8s.api_approved": flag(e.namespace + "/" + e.service_account in api_allow),
        "k8s.ns.name": e.namespace,
        "k8s.pod.name": e.pod,
        "k8s.sa.name": e.service_account,
    }


class Condition:
    def __init__(self, source: str) -> None:
        if not 1 <= len(source) <= 1024:
            raise ValueError("condition length")
        self.tokens = []
        offset = 0
        for m in TOKEN.finditer(source):
            if source[offset : m.start()].strip():
                raise ValueError("unsupported token")
            self.tokens.append(m.group())
            offset = m.end()
        if source[offset:].strip() or len(self.tokens) > 180:
            raise ValueError("unsupported or excessive expression")
        self.i = 0
        self.test = self.expr(0, 0)
        if self.i != len(self.tokens):
            raise ValueError("trailing condition")

    def take(self, expected: str | None = None) -> str:
        if self.i >= len(self.tokens):
            raise ValueError("missing operand")
        t = self.tokens[self.i]
        self.i += 1
        if expected and t != expected:
            raise ValueError("expected " + expected)
        return t

    def maybe(self, k: str) -> bool:
        if self.i < len(self.tokens) and self.tokens[self.i] == k:
            self.i += 1
            return True
        return False

    def value(self) -> str:
        v = self.take()
        if v in ("(", ")", ",", "=", "!=", "=="):
            raise ValueError("invalid literal")
        return json.loads(v) if v.startswith('"') else v

    def expr(self, level: int, depth: int) -> Predicate:
        if depth > 12:
            raise ValueError("condition too deep")
        if level < 2:
            parts = [self.expr(level + 1, depth)]
            while self.maybe(("or", "and")[level]):
                parts.append(self.expr(level + 1, depth))
            if len(parts) == 1:
                return parts[0]
            combine = any if level == 0 else all
            return lambda row: combine(p(row) for p in parts)
        if self.maybe("not"):
            term = self.expr(2, depth + 1)
            return lambda row: not term(row)
        if self.maybe("("):
            term = self.expr(0, depth + 1)
            self.take(")")
            return term
        key = self.take()
        if key not in FIELDS:
            raise ValueError("unknown field")
        op = self.take()
        if op == "in":
            self.take("(")
            values = {self.value()}
            while self.maybe(","):
                values.add(self.value())
            self.take(")")
            return lambda row: row[key] in values
        v = self.value()
        if op in ("=", "=="):
            return lambda row: row[key] == v
        if op == "!=":
            return lambda row: row[key] != v
        if op == "contains":
            return lambda row: v in row[key]
        if op == "startswith":
            return lambda row: row[key].startswith(v)
        if op == "endswith":
            return lambda row: row[key].endswith(v)
        raise ValueError("unsupported operator")


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", str_max_length=1024, allow_inf_nan=False)
    id: str = Field(pattern="^[a-z][a-z0-9-]{1,62}$")
    rule: str = Field(min_length=2, max_length=120)
    desc: str = ""
    condition: str
    output: str = Field(min_length=1, max_length=360)
    priority: str = "WARNING"
    technique: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    severity: float | None = Field(default=None, ge=0, le=10)
    sequence: list[str] = Field(default_factory=list, max_length=5)
    within: int = Field(default=30, ge=1, le=300)
    same_pid: bool = False
    same_path: bool = False
    distinct: Literal["fd.rport", "fd.rip", "dns.name"] | None = None
    threshold: int = Field(default=5, ge=2, le=64)
    enabled: bool = True
    tags: list[str] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def valid(self) -> Rule:
        if self.priority not in PRIORITIES:
            raise ValueError("invalid priority")
        if (self.same_pid or self.same_path) and not self.sequence:
            raise ValueError("sequence required")
        for expr in [self.condition, *self.sequence]:
            Condition(expr)
        return self


class Compiled:
    def __init__(self, r: Rule) -> None:
        self.rule = r
        self.test = Condition(r.condition).test
        self.seq = [Condition(s).test for s in r.sequence]
        self.key = hashlib.sha256(r.model_dump_json().encode()).hexdigest()[:20]

    def match(self, e: Event, f: dict, state: dict) -> Signal | None:
        r = self.rule
        ok = self.test(f)
        t = e.timestamp
        if self.seq:
            pending = [p for p in state.get(self.key, []) if 0 <= t - p["start"] <= r.within]
            matched = False
            for p in pending:
                if r.same_pid and p["pid"] != e.pid:
                    continue
                if p["step"] == len(self.seq):
                    if ok and (not r.same_path or (e.path and p["path"] == e.path)):
                        matched = True
                        p["done"] = True
                elif self.seq[p["step"]](f):
                    p.update(step=p["step"] + 1, path=e.path)
            if self.seq[0](f):
                pending.append({"step": 1, "pid": e.pid, "start": t, "path": e.path})
            state[self.key] = [p for p in pending if not p.get("done")][-16:]
            ok = matched
        if ok and r.distinct:
            values = {k: v for k, v in state.get(self.key + "d", {}).items() if 0 <= t - v <= r.within}
            values[f[r.distinct]] = t
            ok = len(values) >= r.threshold
            state[self.key + "d"] = {} if ok else values
        return (
            Signal(
                r.rule,
                r.technique,
                r.severity if r.severity is not None else PRIORITIES[r.priority],
                r.output,
                "rule",
                r.id,
            )
            if ok
            else None
        )


def load_file(p: Path) -> list[dict]:
    raw = p.read_bytes()
    if len(raw) > 131072:
        raise ValueError("policy too large")
    depth = 0
    for token in yaml.scan(raw):
        if isinstance(token, (yaml.AliasToken, yaml.AnchorToken, yaml.TagToken)):
            raise ValueError("YAML references or tags prohibited")
        if isinstance(
            token,
            (
                yaml.BlockMappingStartToken,
                yaml.BlockSequenceStartToken,
                yaml.FlowMappingStartToken,
                yaml.FlowSequenceStartToken,
            ),
        ):
            depth += 1
        if isinstance(token, (yaml.BlockEndToken, yaml.FlowSequenceEndToken, yaml.FlowMappingEndToken)):
            depth -= 1
        if depth > 10:
            raise ValueError("excessive YAML depth")
    result = yaml.safe_load(raw)
    if not isinstance(result, list):
        raise ValueError("expected rule list")
    return result


class RuleSet:
    """Reload a complete candidate atomically; a bad edit retains last known good."""

    def __init__(
        self,
        root: Path,
        techniques: set[str],
        shell_allow: frozenset[str] = frozenset(),
        api_allow: frozenset[str] = frozenset(),
    ) -> None:
        self.root = root
        self.techniques = techniques
        self.shell_allow = shell_allow
        self.api_allow = api_allow
        self.active: tuple[Compiled, ...] = ()
        self.defaults: list[Rule] = []
        self.digest = ""
        self.reload([])

    def reload(self, custom: list[dict]) -> bool:
        files = sorted(self.root.glob("*.yaml"))
        raw = [v for path in files for v in load_file(path)]
        if not raw or len(raw) + len(custom) > 256:
            raise ValueError("empty or excessive policy bundle")
        sha = hashlib.sha256(json.dumps(raw + custom, sort_keys=True).encode()).hexdigest()
        if sha == self.digest:
            return False
        parsed = [Rule.model_validate(item) for item in raw + custom]
        if len({r.id for r in parsed}) != len(parsed) or any(
            r.technique not in self.techniques for r in parsed
        ):
            raise ValueError("duplicate id or unmapped technique")
        candidate = tuple(Compiled(r) for r in parsed if r.enabled)

        # Only cache the pure predicate phase. Temporal transitions, distinct
        # counts and timers are always evaluated against the caller's runtime.
        @lru_cache(maxsize=2048)
        def relevant(values: tuple[tuple[str, str], ...]) -> tuple[Compiled, ...]:
            row = dict(values)
            return tuple(r for r in candidate if r.test(row) or any(step(row) for step in r.seq))

        self._relevant = relevant
        self.defaults = parsed[: len(raw)]
        self.active = candidate
        self.digest = sha
        return True

    def evaluate(self, e: Event, rt: dict) -> list[Signal]:
        f = fields(e, self.shell_allow, self.api_allow)
        state = rt.setdefault("correlations", {})
        if rt.get("bundle") != self.digest:
            state.clear()
            rt["bundle"] = self.digest
        candidates = self._relevant(tuple(f.items()))
        return [s for r in candidates if (s := r.match(e, f, state))]
