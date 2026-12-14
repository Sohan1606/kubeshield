from __future__ import annotations

import shutil
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path

import pytest
from app.demo import normal
from app.detectors.rule_engine import Condition, RuleSet, load_file
from app.mitre.attack_mapper import TECHNIQUES, coverage, enrich
from app.pipeline import rules_for
from pydantic import ValidationError
from replay import CASES, records

from kscore.events import Event
from kscore.settings import Settings


@pytest.fixture(scope="module")
def rules() -> RuleSet:
    return rules_for(Settings())


def test_every_policy_has_coverage(rules: RuleSet) -> None:
    assert set(CASES) == {c.rule.id for c in rules.active}


@pytest.mark.parametrize("case", CASES)
def test_each_rule(case: str, rules: RuleSet) -> None:
    state = {}
    signals = [s for event in records(case) for s in rules.evaluate(event, state)]
    assert case in {s.rule_id for s in signals}
    for signal in signals:
        row = enrich(asdict(signal))
        assert (
            row["phase"] and row["attack_name"] and row["recommendation"] and 0 <= row["severity"] <= 10
        )


@pytest.mark.parametrize(
    "case", ["socket-shell", "download-execute", "sensitive-egress", "dns-fanout", "service-discovery"]
)
def test_expired_sequence_not_matched(case: str, rules: RuleSet) -> None:
    rt = {}
    signals = []
    for i, e in enumerate(records(case)):
        signals.extend(rules.evaluate(e.model_copy(update={"timestamp": 100 + i * 600}), rt))
    assert case not in {s.rule_id for s in signals}


def test_pid_and_path_scope(rules: RuleSet) -> None:
    for case, edit in [("socket-shell", {"pid": 99}), ("download-execute", {"path": "/different"})]:
        rt = {}
        seq = records(case)
        seq[-1] = seq[-1].model_copy(update=edit)
        assert case not in {s.rule_id for e in seq for s in rules.evaluate(e, rt)}


def test_normal_and_bad_token(rules: RuleSet) -> None:
    assert not any(rules.evaluate(e, {}) for e in normal(1, time.time()))
    with pytest.raises(ValidationError):
        Event.model_validate({**normal(1, 10)[0].model_dump(), "password": "not-allowed"})
    for expr in [
        "x = y",
        "evt.type ~ (.*)",
        "evt.type = abc; exit",
        "not " * 30 + "proc.name = x",
        'evt.type = "bad',
        "evt.type in ()",
        "evt.type = read and",
    ]:
        with pytest.raises(ValueError):
            Condition(expr)


def test_reload_keeps_known_good(tmp_path: Path) -> None:
    rule = tmp_path / "rules.yaml"
    shutil.copy(Settings().rules / "default-rules.yaml", rule)
    compiled = RuleSet(tmp_path, set(TECHNIQUES))
    original = compiled.digest
    rule.write_text("- &a {condition: nonsense}\n- *a")
    with pytest.raises(ValueError):
        compiled.reload([])
    assert compiled.digest == original and compiled.evaluate(records("shell-in-container")[0], {})
    rule.write_text((Settings().rules / "crypto-mining.yaml").read_text())
    assert compiled.reload([]) and compiled.digest != original
    with pytest.raises(ValueError):
        compiled.reload(load_file(rule))


def test_heatmap(rules: RuleSet) -> None:
    m = coverage({c.rule.technique for c in rules.active}, Counter({"T1609": 4}))
    assert 10 <= m["covered"] < m["total"] and sum(t["count"] for t in m["techniques"]) == 4
    assert TECHNIQUES["T1611"]["native"] and TECHNIQUES["T1610"]["name"] == "Deploy Container"
