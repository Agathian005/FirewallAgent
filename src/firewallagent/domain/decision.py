"""The four decisions, and the facts and reasons that go with them."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class Effect(StrEnum):
    """Listed from least to most strict. strictness() depends on this order."""

    ALLOW = "allow"
    MONITOR = "monitor"
    REQUIRE_APPROVAL = "require_approval"
    BLOCK = "block"

    @property
    def strictness(self) -> int:
        return list(Effect).index(self)


class Classification(StrEnum):
    """How sensitive a resource is. Listed from least to most sensitive."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"

    @property
    def sensitivity(self) -> int:
        return list(Classification).index(self)


class Trust(StrEnum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class Reason(BaseModel):
    model_config = ConfigDict(frozen=True)

    policy: str | None  # None when the reason is not a stored policy
    effect: Effect
    message: str


class Decision(BaseModel):
    model_config = ConfigDict(frozen=True)

    effect: Effect
    reasons: list[Reason]
    classification: Classification | None = None
