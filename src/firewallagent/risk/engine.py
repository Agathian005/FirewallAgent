"""Combines clues into one score from 0 to 100, and the score with the policy decision.

Each clue has a weight (how much it can matter) and a value from 0 to 1 (how strongly it
is present). The score is

    100 * (1 - (1 - w1*v1) * (1 - w2*v2) * ...)

Read each bracket as "the chance that this clue means nothing". Multiplying them gives the
chance that none of the clues mean anything. The score is the rest. It can never pass 100,
and another clue can never lower it. The formula treats clues as independent. Some are
related, so the score is a ranking and not a real probability.
"""

import math
from collections.abc import Sequence
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field

from firewallagent.domain.decision import Decision, Effect, Reason, Trust

# Chosen by judgement, not learned. docs/evaluation.md shows how well they work.
WEIGHTS = {
    "policy": 0.70,
    "sensitive_data": 0.60,
    "possible_leak": 0.60,
    "probing": 0.60,
    "untrusted_destination": 0.50,
    "loop": 0.40,
    "task_mismatch": 0.35,
    "follows_document": 0.30,
    "anomaly": 0.30,  # alone it reaches 30, so machine learning alone can only mark a call
    "sensitive_resource": 0.25,
}
POLICY_VALUES = {
    Effect.ALLOW: 0.0,
    Effect.MONITOR: 0.15,
    Effect.REQUIRE_APPROVAL: 0.4,
    Effect.BLOCK: 1.0,
}
SERIOUS_DATA = 0.5  # one email address is below this; a phone number is above


class Signal(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    value: float = Field(ge=0, le=1)
    message: str


@dataclass(frozen=True)
class Thresholds:
    monitor: int
    approval: int
    block: int

    def __post_init__(self) -> None:
        if not 0 < self.monitor < self.approval < self.block <= 100:
            raise ValueError("risk levels must rise: 0 < monitor < approval < block <= 100")

    def effect_of(self, score: int) -> tuple[Effect, int]:
        if score >= self.block:
            return Effect.BLOCK, self.block
        if score >= self.approval:
            return Effect.REQUIRE_APPROVAL, self.approval
        if score >= self.monitor:
            return Effect.MONITOR, self.monitor
        return Effect.ALLOW, 0


def score(signals: Sequence[Signal]) -> int:
    harmless = math.prod(1 - WEIGHTS[s.name] * s.value for s in signals)
    return math.floor(100 * (1 - harmless) + 0.5 + 1e-9)


def policy_signal(decision: Decision) -> Signal:
    value = POLICY_VALUES[decision.effect]
    return Signal(name="policy", value=value, message=decision.reasons[0].message)


def combine(
    policy: Decision, signals: Sequence[Signal], levels: Thresholds, trust: Trust | None = None
) -> Decision:
    """The strictest of three answers: the policy, the score, and one fixed rule.

    Because the strictest wins, no score can ever loosen what the policy decided.
    """
    reasons = list(policy.reasons)
    total = score(signals)
    effect, level = levels.effect_of(total)
    if effect is not Effect.ALLOW:
        name = effect.removeprefix("require_")
        message = f"Risk score {total} of 100 reaches the {name} level ({level})."
        reasons.append(Reason(policy=None, effect=effect, message=message))
    if trust is Trust.UNTRUSTED and any(
        s.name == "sensitive_data" and s.value >= SERIOUS_DATA for s in signals
    ):
        message = "Sensitive data may never go to an untrusted destination."
        reasons.append(Reason(policy=None, effect=Effect.BLOCK, message=message))
    reasons.sort(key=lambda reason: reason.effect.strictness, reverse=True)
    return Decision(effect=reasons[0].effect, reasons=reasons, classification=policy.classification)
