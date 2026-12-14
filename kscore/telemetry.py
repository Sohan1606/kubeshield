from __future__ import annotations

import logging
import os

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from prometheus_client import Counter, Histogram

tracer = trace.get_tracer("kubeshield")
prop = TraceContextTextMapPropagator()
EVENTS = Counter("kubeshield_events", "Sensor events", ["stage"])
ALERTS = Counter("kubeshield_alerts", "Alerts and suppressions", ["result"])
FAILURES = Counter("kubeshield_errors", "Dependency or worker failures", ["stage"])
ACTIONS = Counter("kubeshield_actions", "Response results", ["status", "action"])
LATENCY = Histogram("kubeshield_work_seconds", "Processing duration", ["stage"])


def setup(name: str) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    for lib in ("httpx", "httpcore", "botocore", "urllib3", "kubernetes", "sqlalchemy.engine"):
        logging.getLogger(lib).setLevel(logging.ERROR)
    if os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") and not isinstance(
        trace.get_tracer_provider(), TracerProvider
    ):
        provider = TracerProvider(resource=Resource.create({"service.name": "kubeshield-" + name}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(timeout=3)))
        trace.set_tracer_provider(provider)


def carrier() -> str:
    item: dict[str, str] = {}
    prop.inject(item)
    return item.get("traceparent", "")
