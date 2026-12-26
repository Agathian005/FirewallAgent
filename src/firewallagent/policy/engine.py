"""Decides whether a tool call may run. No database, no network: facts in, decision out.

The rules of combination:
1. If the user limited the task, a call outside that limit is blocked.
2. If no policy matches, the call is blocked (default deny).
3. If several policies match, the strictest one wins, whatever their order.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from firewallagent.domain.decision import Classification, Decision, Effect, Reason, Trust


class AllowedAction(BaseModel):
    """One thing a user permits within a task. In a pattern, * stands for any text."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool: str = Field(max_length=129, description="Tool and operation, as in file_reader.read")
    resource: str = Field(max_length=500, description="For example document:public/*")


class PolicyConditions(BaseModel):
    """Every condition that is given must hold. A condition left out is not checked."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    roles: list[str] | None = Field(default=None, min_length=1)
    tools: list[str] | None = Field(default=None, min_length=1)
    resources: list[str] | None = Field(default=None, min_length=1)
    classifications: list[Classification] | None = Field(default=None, min_length=1)
    destination: Trust | None = None


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,99}$")
    description: str = Field(max_length=500)
    effect: Effect
    enabled: bool = True
    conditions: PolicyConditions

    @model_validator(mode="after")
    def permission_names_its_tools(self) -> Self:
        """Without this, an empty form would create a policy that allows everything."""
        if self.effect is not Effect.BLOCK and self.conditions.tools is None:
            raise ValueError("a policy that can let a call run must name its tools")
        return self


@dataclass(frozen=True)
class ResourceLabel:
    pattern: str
    classification: Classification


@dataclass(frozen=True)
class PolicySet:
    """Everything an administrator has configured, as it was at one moment."""

    policies: Sequence[Policy]
    labels: Sequence[ResourceLabel]
    trusted_domains: frozenset[str]
    identifiers: Sequence[tuple[str, re.Pattern[str]]] = ()  # custom sensitive-data patterns


@dataclass(frozen=True)
class CallFacts:
    agent_role: str
    tool: str
    resource: str
    destination: str | None
    allowed_actions: Sequence[AllowedAction] | None  # None: the user set no limit


def classify(resource: str, labels: Sequence[ResourceLabel]) -> Classification:
    """The most sensitive matching label. An unlabelled resource counts as confidential."""
    found = [x.classification for x in labels if fnmatchcase(resource, x.pattern)]
    return max(found, key=lambda c: c.sensitivity, default=Classification.CONFIDENTIAL)


def trust_of(destination: str | None, trusted_domains: frozenset[str]) -> Trust | None:
    """Only an exact domain match is trusted, so evil-atlas.example does not pass."""
    if destination is None:
        return None
    domain = destination.rpartition("@")[2]
    return Trust.TRUSTED if domain in trusted_domains else Trust.UNTRUSTED


def decide(facts: CallFacts, rules: PolicySet) -> Decision:
    classification = classify(facts.resource, rules.labels)
    trust = trust_of(facts.destination, rules.trusted_domains)

    if facts.allowed_actions is not None and not any(
        action.tool == facts.tool and fnmatchcase(facts.resource, action.resource)
        for action in facts.allowed_actions
    ):
        reason = Reason(
            policy=None,
            effect=Effect.BLOCK,
            message="The user did not list this action for this task.",
        )
        return Decision(effect=Effect.BLOCK, reasons=[reason], classification=classification)

    matching = [
        policy
        for policy in rules.policies
        if policy.enabled and _matches(policy.conditions, facts, classification, trust)
    ]
    if not matching:
        reason = Reason(
            policy=None, effect=Effect.BLOCK, message="No policy allows this, so it is blocked."
        )
        return Decision(effect=Effect.BLOCK, reasons=[reason], classification=classification)

    matching.sort(key=lambda policy: policy.effect.strictness, reverse=True)
    return Decision(
        effect=matching[0].effect,
        reasons=[Reason(policy=p.name, effect=p.effect, message=p.description) for p in matching],
        classification=classification,
    )


def _matches(
    wanted: PolicyConditions, facts: CallFacts, classification: Classification, trust: Trust | None
) -> bool:
    return (
        (wanted.roles is None or facts.agent_role in wanted.roles)
        and (wanted.tools is None or facts.tool in wanted.tools)
        and (
            wanted.resources is None
            or any(fnmatchcase(facts.resource, pattern) for pattern in wanted.resources)
        )
        and (wanted.classifications is None or classification in wanted.classifications)
        and (wanted.destination is None or wanted.destination is trust)
    )
