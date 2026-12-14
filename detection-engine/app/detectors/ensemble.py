from __future__ import annotations

from dataclasses import asdict

from app.profiler.profile_builder import observe, score
from kscore.events import Event

from .anomaly_detector import anomalies
from .behavioral_analyzer import Behavior
from .rule_engine import RuleSet


class Ensemble:
    def __init__(self, rules: RuleSet, behavior: Behavior) -> None:
        self.rules = rules
        self.behavior = behavior

    def detect(self, e: Event, profile: dict, rt: dict) -> dict | None:
        signals = self.rules.evaluate(e, rt)
        x, learning = observe(profile, e, rt, bool(signals))
        if not learning:
            signals.extend(anomalies(e, profile, x))
            signals.extend(self.behavior.detect(e, rt, x, profile["profile_data"]["baseline"]))
        if not signals:
            score(profile, 0, e.timestamp)
            return None
        # Correlation is supporting evidence, not an automatic promotion to a
        # disruptive response. All sub-engines remain visible in the detail pane.
        top = max(signals, key=lambda s: s.severity)
        score(profile, top.severity / 10, e.timestamp)
        return {**asdict(top), "signals": [asdict(s) for s in signals], "chain": rt["window"][-20:]}
