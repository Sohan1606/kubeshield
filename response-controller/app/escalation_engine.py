from __future__ import annotations

from state_tracker import Policy, increment

ACTIONS = ("alert", "restrict", "quarantine", "terminate")


def tier(severity: float) -> int:
    if not 0 <= severity <= 10:
        raise ValueError("invalid severity")
    return 1 + int(severity >= 3) + int(severity >= 6) + int(severity >= 9)


def decide(
    threat: dict, state: dict, manual: str | None, now: float, policy: Policy
) -> tuple[str, bool]:
    if manual is not None:
        level = ACTIONS.index(manual) + 1
    else:
        count = increment(state, now, policy)
        level = tier(threat["severity"])
        # Leave some margin for time decay between repeated observations.
        if level == 1 and count >= policy.repeatThreshold - 0.25:
            level = 2
    cooldown = manual is None and level <= state.get("level", 0) and now < state.get("until", 0)
    if not cooldown:
        state.update(level=level, until=now + policy.cooldownSeconds)
    return ACTIONS[level - 1], cooldown
