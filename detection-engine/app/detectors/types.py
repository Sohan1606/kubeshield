from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Signal:
    title: str
    technique: str
    severity: float
    reason: str
    engine: str = "rule"
    rule_id: str = ""
