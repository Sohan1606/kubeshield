from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Iterator
from uuid import UUID

import grpc

from kscore.events import Event
from kscore.settings import Settings
from kscore.telemetry import EVENTS, FAILURES, carrier, prop, tracer

from . import telemetry_pb2 as pb
from . import telemetry_pb2_grpc as rpc

log = logging.getLogger(__name__)


def validate(batch: pb.Batch, source: str, now: float) -> list[Event]:
    UUID(batch.id)
    if not 1 <= len(batch.json) <= 128 or len(batch.traceparent) > 80:
        raise ValueError("batch bounds")
    events = []
    for raw in batch.json:
        if len(raw) > 16384:
            raise ValueError("event too large")
        e = Event.model_validate_json(raw)
        if not now - 300 <= e.timestamp <= now + 20:
            raise ValueError("clock skew")
        if (source == "fixture") != (e.namespace == "ks-fixtures"):
            raise ValueError("fixture boundary")
        events.append(e)
    return events


class Receiver(rpc.TelemetryServicer):
    def __init__(self, cfg: Settings, stream: Any) -> None:
        self.cfg = cfg
        self.stream = stream

    def Stream(
        self, request_iterator: Iterator[pb.Batch], context: grpc.ServicerContext
    ) -> Iterator[pb.Receipt]:
        cn = context.auth_context().get("x509_common_name", [])
        if cn == [b"kubeshield-agent"]:
            source = "agent"
        elif self.cfg.simulator and cn == [b"kubeshield-simulator"]:
            source = "fixture"
        else:
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "Sensor identity required")
            return
        for batch in request_iterator:
            try:
                events = validate(batch, source, time.time())
            except (ValueError, TypeError):
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "Malformed telemetry")
                return
            try:
                with tracer.start_as_current_span(
                    "telemetry.receive",
                    context=prop.extract({"traceparent": batch.traceparent}),
                    record_exception=False,
                ):
                    self.stream.enqueue(events, source, carrier())
                    EVENTS.labels("enqueued").inc(len(events))
            except Exception as error:
                FAILURES.labels("enqueue").inc()
                log.warning("enqueue error %s", type(error).__name__)
                context.abort(grpc.StatusCode.UNAVAILABLE, "Ingestion backpressure")
                return
            yield pb.Receipt(id=batch.id, accepted=len(events))


def start(cfg: Settings, stream: Any) -> grpc.Server:
    def read(name):
        return (cfg.tls / name).read_bytes()

    credentials = grpc.ssl_server_credentials(
        ((read("tls.key"), read("tls.crt")),),
        root_certificates=read("ca.crt"),
        require_client_auth=True,
    )
    server = grpc.server(
        ThreadPoolExecutor(max_workers=12),
        maximum_concurrent_rpcs=64,
        options=[
            ("grpc.max_receive_message_length", 1024 * 1024),
            ("grpc.max_connection_age_ms", 300000),
        ],
    )
    rpc.add_TelemetryServicer_to_server(Receiver(cfg, stream), server)
    if not server.add_secure_port("0.0.0.0:50051", credentials):
        raise RuntimeError("could not bind gRPC")
    server.start()
    return server
