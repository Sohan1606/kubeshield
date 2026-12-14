"""Sharded Redis Streams. Every shard has one logical consumer at a time;
replay its pending entries before fetching new messages. XACK only after DB commit.
"""

from __future__ import annotations

import hashlib
import logging
from collections import defaultdict
from functools import lru_cache
from typing import Callable, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from redis import Redis, ResponseError

from kscore.events import Event
from kscore.settings import Settings
from kscore.telemetry import FAILURES, prop, tracer

log = logging.getLogger("streams")
GROUP = "detectors-v1"
ENQUEUE = """
for i,key in ipairs(KEYS) do
 if redis.call('XLEN',key)>=tonumber(ARGV[1]) then return 0 end
end
for i,key in ipairs(KEYS) do redis.call('XADD',key,'*','payload',ARGV[i+1]) end
return 1
"""


@lru_cache(maxsize=4096)
def partition(family: str, shards: int) -> int:
    return int.from_bytes(hashlib.blake2s(family.encode(), digest_size=4).digest(), "big") % shards


class Envelope(BaseModel):
    """Recheck the reserved fixture boundary on the consumer as well."""

    model_config = ConfigDict(extra="forbid")
    traceparent: str = Field(max_length=80)
    source: Literal["agent", "fixture"]
    rows: list[Event] = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def boundary(self) -> Envelope:
        if any((e.namespace == "ks-fixtures") != (self.source == "fixture") for e in self.rows):
            raise ValueError("fixture boundary")
        return self


class Streams:
    def __init__(self, cfg: Settings, client: Redis) -> None:
        self.cfg = cfg
        self.client = client
        self.keys = [f"ks:events:{i}" for i in range(cfg.shards)]
        for key in self.keys:
            try:
                client.xgroup_create(key, GROUP, "0", mkstream=True)
            except ResponseError as err:
                if "BUSYGROUP" not in str(err):
                    raise

    def enqueue(self, events: list[Event], source: str, traceparent: str) -> None:
        if not 1 <= len(events) <= 128:
            raise ValueError("frame size")
        groups: dict[str, list[Event]] = defaultdict(list)
        for e in events:
            groups[self.keys[partition(e.family, len(self.keys))]].append(e)
        args = [
            Envelope(traceparent=traceparent, source=source, rows=rows).model_dump_json(
                exclude_defaults=True
            )
            for rows in groups.values()
        ]
        if not self.client.eval(ENQUEUE, len(groups), *groups, self.cfg.max_backlog, *args):
            raise BufferError("stream capacity")

    def consume_one(self, shard: int, fn: Callable) -> bool:
        client = self.client
        key = self.keys[shard]
        if not client.xlen(key):
            return False
        lease = client.lock(key + ":lease", timeout=90, blocking_timeout=0, thread_local=False)
        if not lease.acquire(blocking=False):
            return False
        try:
            messages = []
            for pos in ("0", ">"):
                groups = client.xreadgroup(GROUP, "serial", {key: pos}, count=4)
                messages = [(id, fields) for _, batch in groups for id, fields in batch]
                if messages:
                    break
            for id, fields in messages:
                try:
                    msg = Envelope.model_validate_json(fields["payload"])
                    with tracer.start_as_current_span(
                        "streams.deliver",
                        context=prop.extract({"traceparent": msg.traceparent}),
                        record_exception=False,
                    ):
                        fn(msg.rows, msg.source)
                except Exception as exc:
                    attempts = client.hincrby(key + ":errors", id, 1)
                    FAILURES.labels("stream_delivery").inc()
                    if attempts < 8:
                        raise
                    # Preserve the frame for explicit replay after operator review.
                    log.error("dead-letter shard=%d id=%s reason=%s", shard, id, type(exc).__name__)
                    client.xadd(
                        "ks:dead",
                        {
                            "payload": fields.get("payload", ""),
                            "id": id,
                            "stream": key,
                            "reason": type(exc).__name__,
                        },
                    )
                if not lease.owned():
                    raise TimeoutError("shard lease expired")
                pipe = client.pipeline()
                pipe.xack(key, GROUP, id)
                pipe.xdel(key, id)
                pipe.hdel(key + ":errors", id)
                pipe.execute()
            return bool(messages)
        finally:
            if lease.owned():
                lease.release()
