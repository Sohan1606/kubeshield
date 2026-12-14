from __future__ import annotations

import logging
import os

import httpx

from kscore.settings import Settings


def notify(cfg: Settings, job: dict) -> None:
    t = job["threat"]
    logging.getLogger(__name__).info(
        "response job=%s action=%s severity=%.1f", job["id"], job["action"], t["severity"]
    )
    if cfg.notify:
        headers = {"Idempotency-Key": job["id"]}
        if token := os.getenv("INCIDENT_TOKEN"):
            headers["Authorization"] = "Bearer " + token
        # Static operator-configured HTTPS endpoint. Never follow redirects or
        # forward event-supplied URLs, arbitrary labels or log content.
        httpx.post(
            cfg.notify,
            headers=headers,
            json={
                "threat": t["id"],
                "action": job["action"],
                "severity": t["severity"],
                "technique": t["technique"],
                "namespace": t["pod_info"]["namespace"],
            },
            timeout=4,
            follow_redirects=False,
            trust_env=False,
        ).raise_for_status()
