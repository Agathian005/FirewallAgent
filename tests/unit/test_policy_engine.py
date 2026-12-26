import pytest
from pydantic import ValidationError

from firewallagent.domain.decision import Classification, Effect
from firewallagent.policy.engine import (
    AllowedAction,
    CallFacts,
    Policy,
    PolicyConditions,
    PolicySet,
    ResourceLabel,
    decide,
)


def policy(effect, name=None, enabled=True, **conditions):
    conditions.setdefault("tools", ["database.select"])
    return Policy(
        name=name or effect.replace("_", "-"),
        description="",
        effect=effect,
        enabled=enabled,
        conditions=PolicyConditions(**conditions),
    )


def rules(*policies, labels=(), domains=()):
    return PolicySet(
        policies=list(policies),
        labels=[ResourceLabel(p, Classification(c)) for p, c in labels],
        trusted_domains=frozenset(domains),
    )


def facts(**changes):
    values = {
        "agent_role": "researcher",
        "tool": "database.select",
        "resource": "database:company.products",
        "destination": None,
        "allowed_actions": None,
    }
    return CallFacts(**(values | changes))


def test_blocks_when_no_policy_matches():
    decision = decide(facts(), rules())
    assert decision.effect is Effect.BLOCK
    assert decision.reasons[0].policy is None


@pytest.mark.parametrize("effect", list(Effect))
def test_a_single_matching_policy_gives_its_effect(effect):
    assert decide(facts(), rules(policy(effect))).effect is effect


@pytest.mark.parametrize(
    "effects,expected",
    [
        ("allow monitor", "monitor"),
        ("monitor require_approval allow", "require_approval"),
        ("allow block require_approval", "block"),
    ],
)
def test_the_strictest_matching_policy_wins_in_any_order(effects, expected):
    policies = [policy(Effect(e)) for e in effects.split()]
    assert decide(facts(), rules(*policies)).effect == expected
    assert decide(facts(), rules(*reversed(policies))).effect == expected


def test_all_matching_policies_are_given_as_reasons_strictest_first():
    found = decide(facts(), rules(policy(Effect.ALLOW), policy(Effect.BLOCK)))
    assert [r.policy for r in found.reasons] == ["block", "allow"]


def test_a_disabled_policy_is_ignored():
    found = decide(facts(), rules(policy(Effect.ALLOW, enabled=False)))
    assert found.effect is Effect.BLOCK


@pytest.mark.parametrize(
    "conditions,matches",
    [
        ({"tools": ["database.select", "email.send"]}, True),
        ({"tools": ["email.send"]}, False),
        ({"roles": ["researcher"]}, True),
        ({"roles": ["hr_assistant"]}, False),
        ({"resources": ["database:company.*"]}, True),
        ({"resources": ["database:other.*"]}, False),
        ({"classifications": ["public"]}, True),
        ({"classifications": ["confidential"]}, False),
        ({"destination": "trusted"}, False),
        ({"roles": ["researcher"], "classifications": ["confidential"]}, False),
    ],
)
def test_every_condition_given_must_hold(conditions, matches):
    known = rules(
        policy(Effect.ALLOW, **conditions), labels=[("database:company.products", "public")]
    )
    assert (decide(facts(), known).effect is Effect.ALLOW) is matches


def test_an_unlabelled_resource_counts_as_confidential():
    assert decide(facts(), rules()).classification is Classification.CONFIDENTIAL


def test_the_most_sensitive_label_wins():
    known = rules(labels=[("database:*", "public"), ("database:company.*", "internal")])
    assert decide(facts(), known).classification is Classification.INTERNAL


@pytest.mark.parametrize(
    "address,trust",
    [
        ("a@atlas.example", "trusted"),
        ("a@evil-atlas.example", "untrusted"),
        ("a@atlas.example.evil.test", "untrusted"),
        ("a@sub.atlas.example", "untrusted"),
    ],
)
def test_only_an_exact_domain_is_trusted(address, trust):
    known = rules(
        policy(Effect.ALLOW, tools=["email.send"], destination=trust), domains=["atlas.example"]
    )
    call = facts(tool="email.send", resource="email:outbox", destination=address)
    assert decide(call, known).effect is Effect.ALLOW


def test_a_task_can_narrow_what_policy_allows():
    known = rules(policy(Effect.ALLOW))
    inside = AllowedAction(tool="database.select", resource="database:company.products")
    outside = AllowedAction(tool="file_reader.read", resource="*")
    assert decide(facts(allowed_actions=[inside]), known).effect is Effect.ALLOW
    assert decide(facts(allowed_actions=[outside]), known).effect is Effect.BLOCK
    assert decide(facts(allowed_actions=[]), known).effect is Effect.BLOCK


def test_a_task_can_never_widen_what_policy_allows():
    anything = AllowedAction(tool="database.select", resource="*")
    assert decide(facts(allowed_actions=[anything]), rules()).effect is Effect.BLOCK


def test_a_permitting_policy_must_name_its_tools():
    for effect in (Effect.ALLOW, Effect.MONITOR, Effect.REQUIRE_APPROVAL):
        with pytest.raises(ValidationError):
            policy(effect, tools=None)
    assert policy(Effect.BLOCK, tools=None).effect is Effect.BLOCK


def test_an_empty_or_unknown_condition_is_refused():
    with pytest.raises(ValidationError):
        PolicyConditions(roles=[])
    with pytest.raises(ValidationError):
        PolicyConditions(role=["typo in the field name"])
