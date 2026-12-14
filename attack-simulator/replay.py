"""Strictly synthetic. Default: print NDJSON to stdout, no network. The only
network sink allowed is an mTLS fixture receiver, never an event destination.
"""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path
from uuid import uuid4

from scenarios import (
    additional,
    container_escape,
    crypto_miner,
    data_exfiltration,
    download_execute,
    kubernetes_api,
    lateral_movement,
    privilege_escalation,
    reverse_shell,
    sensitive_read,
    shell_in_container,
)

from kscore.events import Event

CASES = {
    "shell-in-container": shell_in_container.ROWS,
    "download-execute": download_execute.ROWS,
    "sensitive-file": sensitive_read.ROWS,
    "socket-shell": reverse_shell.ROWS,
    "service-discovery": lateral_movement.ROWS,
    "api-credential": kubernetes_api.ROWS,
    "mining-traffic": crypto_miner.ROWS,
    "namespace-change": container_escape.ROWS,
    "privilege-change": privilege_escalation.ROWS,
    "sensitive-egress": data_exfiltration.ROWS,
    **additional.ROWS,
}


def records(case: str, now: float | None = None) -> list[Event]:
    stamp = now or time.time()
    nonce = uuid4().hex[:10]
    pod = f"fixture-{case}-{nonce}"
    return [
        Event(
            id=uuid4(),
            timestamp=stamp + i * 0.01,
            node="fixture-node",
            namespace="ks-fixtures",
            pod=pod,
            pod_uid=pod,
            container="model",
            container_id=nonce,
            workload=case,
            service_account="no-token",
            revision="v1",
            image="fixture.invalid/metadata:v1",
            pid=10,
            ppid=1,
            comm="app",
            parent="init",
            uid=10001,
            **data,
        )
        for i, data in enumerate(CASES[case])
    ]


def send(events: list[Event], dest: str) -> int:
    import grpc
    from app.ingestion import telemetry_pb2 as pb
    from app.ingestion import telemetry_pb2_grpc as rpc

    if dest not in ("detection-engine:50051", "127.0.0.1:50051"):
        raise ValueError("fixture destination not permitted")
    directory = Path(os.getenv("TLS_DIR", "/etc/kubeshield/tls"))
    pem = [(directory / p).read_bytes() for p in ("ca.crt", "tls.key", "tls.crt")]
    cred = grpc.ssl_channel_credentials(*pem)
    frame = pb.Batch(
        id=str(uuid4()), json=[e.model_dump_json(exclude_defaults=True).encode() for e in events]
    )
    with grpc.secure_channel(
        dest, cred, options=[("grpc.ssl_target_name_override", "detection-engine")]
    ) as channel:
        replies = list(
            rpc.TelemetryStub(channel).Stream(iter([frame]), timeout=15, wait_for_ready=True)
        )
        if len(replies) != 1 or replies[0].id != frame.id or replies[0].accepted != len(events):
            raise RuntimeError("receipt mismatch")
        return replies[0].accepted


def main() -> None:
    parser = argparse.ArgumentParser(description="KubeShield metadata fixtures")
    parser.add_argument("--case", choices=sorted(CASES))
    parser.add_argument("--send", choices=["detection-engine:50051", "127.0.0.1:50051"])
    parser.add_argument(
        "--metrics-port", type=int, default=0, help="Serve /metrics for the lifetime of a replay job"
    )
    a = parser.parse_args()
    if a.metrics_port and (not a.send or not 1024 <= a.metrics_port <= 65535):
        parser.error("metrics requires --send and an unprivileged port")
    events = [e for case in ([a.case] if a.case else CASES) for e in records(case)]
    if a.send:
        from prometheus_client import CollectorRegistry, Counter, Histogram, start_http_server

        registry = CollectorRegistry()
        sent = Counter("kubeshield_fixture_records", "Accepted synthetic records", registry=registry)
        latency = Histogram(
            "kubeshield_fixture_request_seconds", "Replay time including TLS", registry=registry
        )
        listener = start_http_server(a.metrics_port, registry=registry) if a.metrics_port else None
        try:
            with latency.time():
                accepted = send(events, a.send)
                sent.inc(accepted)
            print(f"Accepted {accepted} synthetic records")
        finally:
            if listener:
                listener[0].shutdown()
                listener[0].server_close()
    else:
        for e in events:
            print(e.model_dump_json(exclude_defaults=True))


if __name__ == "__main__":
    main()
