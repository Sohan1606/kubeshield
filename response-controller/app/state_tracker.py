"""Leaky counters are persisted in the same transaction that claims the job."""

from __future__ import annotations

import math

from pydantic import BaseModel, ConfigDict, Field


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    namespaces: list[str] = Field(default_factory=list, max_length=100)
    maxTier: int = Field(default=1, ge=1, le=4)
    cooldownSeconds: int = Field(default=180, ge=0, le=86400)
    halfLifeSeconds: int = Field(default=600, ge=30, le=86400)
    repeatThreshold: int = Field(default=3, ge=2, le=100)
    allowNodeCordon: bool = False
    allowImageBlock: bool = False


def increment(state: dict, now: float, p: Policy) -> float:
    elapsed = max(0.0, now - state.get("updated", now))
    weighted = state.get("count", 0) * math.exp2(-elapsed / p.halfLifeSeconds) + 1
    state.update(updated=now, count=weighted)
    return weighted
