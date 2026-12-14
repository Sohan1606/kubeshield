from __future__ import annotations

import logging
import time
from typing import Any

from escalation_engine import ACTIONS as LEVELS
from escalation_engine import decide
from forensics.capture import save, snapshot
from state_tracker import Policy

from kscore.settings import Settings
from kscore.telemetry import ACTIONS, FAILURES, prop, tracer

from .alert_handler import notify
from .quarantine_handler import quarantine
from .restrict_handler import restrict
from .target import TIMEOUT, Cluster, Target
from .terminate_handler import terminate

PLAN = {
    "alert": ["Record alert", "Notify security team"],
    "restrict": ["Restrict egress", "Annotate pod", "Request seccomp rollout"],
    "quarantine": [
        "Preserve evidence",
        "Deny ingress and egress",
        "Cordon worker",
        "Scale deployment to zero",
    ],
    "terminate": [
        "Preserve evidence",
        "Block exact image reference",
        "Request immediate pod deletion",
        "Notify incident workflow",
    ],
}
log = logging.getLogger(__name__)


def execute(
    cfg: Settings, store: Any, api: Cluster | None, job: dict, policy: Policy, info: dict
) -> str:
    t = job["threat"]
    action = job["action"]
    level = LEVELS.index(action) + 1
    info["plan"] = PLAN[action]
    if not job.get("manual") and t.get("status") == "whitelisted":
        return "held"
    if job["cooldown"]:
        return "cooldown"
    if cfg.demo or t["source"] != "agent":
        return "simulated"
    if action == "alert":
        notify(cfg, job)
        return "notified" if cfg.notify else "logged"
    if not cfg.enforce:
        return "simulated"
    ns = t["pod_info"]["namespace"]
    if (
        api is None
        or ns not in policy.namespaces
        or level > min(policy.maxTier, cfg.max_tier)
        or ns not in cfg.allow_ns
        or time.time() - t["timestamp"] > 300
    ):
        return "held"
    if level == 3 and not (cfg.allow_cordon and policy.allowNodeCordon):
        return "held"
    if level == 4 and not (cfg.admission and cfg.allow_block and policy.allowImageBlock and cfg.notify):
        return "held"
    target = Target(api, cfg, t, lambda state: store.checkpoint(job, state))
    if level >= 3:
        logs = ""
        if cfg.capture_logs:
            logs = api.core.read_namespaced_pod_log(
                target.name,
                ns,
                container=t["pod_info"]["container"],
                limit_bytes=16384,
                tail_lines=150,
                _request_timeout=TIMEOUT,
            )
        info.update(save(cfg, job["id"], snapshot(t, logs)))
        store.checkpoint(job, info)
    if level == 2:
        restrict(target, info)
    elif level == 3:
        quarantine(target, info)
    else:
        terminate(target, store, info)
    info["kubernetes_accepted"] = True
    if cfg.notify:
        notify(cfg, job)
        info["notification_sent"] = True
    return "requested"


def process(store: Any, cfg: Settings, policy: Policy, api: Cluster | None = None) -> bool:
    job = store.claim(decide, policy)
    if not job:
        return False
    context = prop.extract({"traceparent": job.get("traceparent", "")})
    with tracer.start_as_current_span(
        "response." + job["action"], context=context, record_exception=False
    ):
        info: dict = {}
        try:
            status = execute(cfg, store, api, job, policy, info)
        except Exception as e:
            status = "uncertain"
            info["error"] = type(e).__name__
            FAILURES.labels("response").inc()
            log.error("manual reconciliation required job=%s error=%s", job["id"], type(e).__name__)
        store.finish(job, status, info)
        ACTIONS.labels(status, job["action"]).inc()
    return True
