"""Orchestration shared by the detector replicas and isolated demo runner."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any
from uuid import uuid4

from kubernetes import client, config

from app.detectors.behavioral_analyzer import Behavior
from app.detectors.ensemble import Ensemble
from app.detectors.rule_engine import RuleSet
from app.mitre.attack_mapper import TECHNIQUES, enrich
from app.profiler.kubernetes import publish
from app.profiler.profile_builder import new_profile
from app.profiler.profile_comparator import drift
from kscore.events import Event
from kscore.settings import Settings
from kscore.telemetry import EVENTS, LATENCY, tracer

log = logging.getLogger(__name__)


def rules_for(cfg: Settings) -> RuleSet:
    return RuleSet(cfg.rules, set(TECHNIQUES), cfg.shell_allow, cfg.trusted_api)


class Engine:
    def __init__(self, cfg: Settings, store: Any) -> None:
        self.cfg = cfg
        self.store = store
        self.rules = rules_for(cfg)
        self.lock = threading.RLock()
        self.detector = Ensemble(
            self.rules, Behavior(cfg.models, cfg.deep, allow_synthetic=cfg.demo or cfg.mode == "lab")
        )
        self.kube = None
        if cfg.mode == "cluster":
            config.load_incluster_config()
            self.kube = client.CustomObjectsApi()
        self.refresh()

    def refresh(self) -> None:
        extra = []
        if self.kube:
            custom = self.kube.list_namespaced_custom_object(
                "kubeshield.ai", "v1", self.cfg.namespace, "threatrules", limit=257, _request_timeout=5
            )
            if custom.get("metadata", {}).get("continue"):
                raise ValueError("too many rules")
            extra = [{**x["spec"], "id": "cr-" + x["metadata"]["name"]} for x in custom["items"]]
        with self.lock:
            self.rules.reload(self.store.rules() + extra)
        if self.kube:
            self.store.register_catalog([x for x in extra])
            for profile in self.store.dirty_profiles():
                publish(self.kube, profile, self.cfg.namespace)
                self.store.mark_published(profile)

    def analyze(self, e: Event, profile: dict, rt: dict, source: str) -> dict | None:
        finding = self.detector.detect(e, profile, rt)
        if not finding:
            return None
        t = enrich(finding)
        t["chain"] = list(t["chain"])
        now = time.time()
        if source == "demo":
            now = min(now, e.timestamp + 0.04 + (e.pid % 32) / 100)
        return dict(
            **t,
            id=str(uuid4()),
            event_id=str(e.id),
            timestamp=e.timestamp,
            detected_at=now,
            source=source,
            attack_technique=t["technique"],
            pod_info=e.identity(),
            status="open",
            analyst_notes="",
            response_status="pending",
            response_action="pending",
            profile=e.key,
            responded_at=None,
        )

    def ingest(self, events: list[Event], source: str = "agent") -> list[dict]:
        if (source == "demo") != self.cfg.demo or source not in ("demo", "agent", "fixture"):
            raise ValueError("source mismatch")
        if source == "fixture" and not self.cfg.simulator:
            raise ValueError("fixtures disabled")
        with (
            self.lock,
            LATENCY.labels("detect").time(),
            tracer.start_as_current_span("detect.batch", record_exception=False) as span,
        ):
            span.set_attribute("batch.size", len(events))
            out = self.store.commit(events, source, new_profile, self.analyze, drift)
            EVENTS.labels("committed_or_duplicate").inc(len(events))
            return out
