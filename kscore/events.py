"""Strict shared telemetry contract. No unbounded payload or opaque extra data."""

from __future__ import annotations

import hashlib
from ipaddress import ip_address
from pathlib import PurePosixPath
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

Name = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", max_length=253)]
Text = Annotated[str, StringConstraints(max_length=512, pattern=r"^[^\x00-\x1f\x7f]*$")]
Pos = Annotated[int, Field(ge=0, le=4294967295)]
Resource = Annotated[float, Field(ge=0, le=1e20)]
CALLS = (
    "execve",
    "exec",
    "fork",
    "exit",
    "open",
    "openat",
    "read",
    "write",
    "create",
    "delete",
    "chmod",
    "socket",
    "connect",
    "accept",
    "sendto",
    "sendmsg",
    "recvmsg",
    "dup2",
    "ptrace",
    "setuid",
    "capset",
    "mount",
    "unshare",
    "setns",
    "capability",
    "dns",
    "resource",
    "api",
    "flow",
)


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, str_max_length=512)
    id: UUID
    timestamp: float = Field(gt=0, lt=253402300799)
    node: Name
    namespace: Name
    pod: Name
    pod_uid: Name
    workload: Name
    container: Name
    container_id: Name
    image: Text = Field(min_length=1)
    revision: Text = Field(min_length=1)
    service_account: Name
    labels: dict[Text, Text] = Field(default_factory=dict, max_length=32)
    event_type: str
    pid: Pos = 0
    ppid: Pos = 0
    tid: Pos = 0
    uid: Pos = 0
    arg: Pos = 0
    fd: int = Field(default=0, ge=-2147483648, le=2147483647)
    comm: Text = ""
    parent: Text = ""
    path: Text = ""
    remote: str = ""
    peer: Text = ""
    dns: Text = ""
    port: int = Field(default=0, ge=0, le=65535)
    verb: Literal["", "exec", "cp", "list", "read", "denied", "create"] = ""
    protocol: Literal["", "tcp", "udp", "stratum", "https"] = ""
    cpu: Resource = 0
    memory: Resource = 0
    io: Resource = 0

    @field_validator("event_type")
    @classmethod
    def valid_kind(cls, v: str) -> str:
        if v not in CALLS:
            raise ValueError("unknown event type")
        return v

    @field_validator("remote")
    @classmethod
    def valid_ip(cls, v: str) -> str:
        if "%" in v:
            raise ValueError("scope not permitted")
        return str(ip_address(v)) if v else ""

    @property
    def process(self) -> str:
        return PurePosixPath(self.path).name if self.event_type == "execve" and self.path else self.comm

    @property
    def actor(self) -> str:
        return self.comm if self.event_type == "execve" else self.parent

    @property
    def mode(self) -> str:
        if self.event_type == "execve":
            return "execute"
        if self.event_type in ("delete", "chmod", "create", "write"):
            return self.event_type
        if self.event_type in ("open", "openat") and self.arg & 64:
            return "create"
        if self.event_type in ("open", "openat") and self.arg & 3:
            return "write"
        return "read"

    @property
    def target(self) -> str:
        return self.peer or self.dns or self.remote

    @property
    def family(self) -> str:
        return "/".join((self.namespace, self.workload, self.container))

    @property
    def key(self) -> str:
        return (
            "ap-"
            + hashlib.sha256(f"{self.family}\0{self.revision}\0{self.image}".encode()).hexdigest()[:28]
        )

    def identity(self) -> dict:
        return self.model_dump(
            include={
                "node",
                "pod",
                "namespace",
                "pod_uid",
                "image",
                "container_id",
                "workload",
                "revision",
                "service_account",
                "labels",
                "container",
            }
        )

    def compact(self) -> dict:
        return dict(
            id=str(self.id),
            timestamp=self.timestamp,
            event_type=self.event_type,
            process=self.process,
            parent=self.actor,
            pid=self.pid,
            ppid=self.ppid,
            fd=self.fd,
            path=self.path,
            mode=self.mode,
            remote=self.remote,
            peer=self.peer,
            port=self.port,
            protocol=self.protocol,
            dns=self.dns,
            arg=self.arg,
            uid=self.uid,
            verb=self.verb,
        )
