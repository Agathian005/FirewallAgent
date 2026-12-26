import pytest

from firewallagent.domain.decision import Classification as C
from firewallagent.domain.decision import Decision, Effect, Reason, Trust
from firewallagent.risk.engine import WEIGHTS, Signal, Thresholds, combine, score

T = Thresholds(monitor=30, approval=60, block=85)


def policy(effect):
    reason = Reason(policy="p", effect=effect, message="m")
    return Decision(effect=effect, reasons=[reason], classification=C.PUBLIC)


def signal(name, value=1.0):
    return Signal(name=name, value=value, message=name)


def test_no_signals_is_zero_and_the_score_never_passes_100():
    assert score([]) == 0
    assert 95 < score([signal(name) for name in WEIGHTS]) <= 100


def test_worked_example():
    # 1 - (1 - 0.50) * (1 - 0.35) = 0.675
    assert score([signal("untrusted_destination"), signal("task_mismatch")]) == 68


def test_more_evidence_never_lowers_the_score():
    signals = []
    last = 0
    for name in WEIGHTS:
        signals.append(signal(name, 0.4))
        assert score(signals) >= last
        last = score(signals)


@pytest.mark.parametrize("effect", list(Effect))
def test_a_low_score_never_loosens_the_policy(effect):
    assert combine(policy(effect), [], T).effect is effect


@pytest.mark.parametrize(
    "signals,expected",
    [
        ([], "allow"),
        ([signal("anomaly")], "monitor"),
        ([signal("untrusted_destination"), signal("task_mismatch")], "require_approval"),
        (
            [signal("possible_leak"), signal("untrusted_destination"), signal("task_mismatch")],
            "block",
        ),
    ],
)
def test_a_high_score_tightens_an_allowed_call(signals, expected):
    assert combine(policy(Effect.ALLOW), signals, T).effect == expected


def test_machine_learning_alone_can_only_mark_a_call_for_review():
    assert combine(policy(Effect.ALLOW), [signal("anomaly")], T).effect is Effect.MONITOR


def test_sensitive_data_to_an_untrusted_place_is_blocked_whatever_the_score():
    weak = Signal(name="sensitive_data", value=0.5, message="phones")
    loose = Thresholds(monitor=98, approval=99, block=100)
    result = combine(policy(Effect.ALLOW), [weak], loose, trust=Trust.UNTRUSTED)
    assert result.effect is Effect.BLOCK
    assert combine(policy(Effect.ALLOW), [weak], loose, trust=Trust.TRUSTED).effect is Effect.ALLOW


def test_the_strictest_reason_comes_first():
    result = combine(policy(Effect.ALLOW), [signal("anomaly")], T)
    assert [r.effect for r in result.reasons] == ["monitor", "allow"]


@pytest.mark.parametrize("levels", [(60, 30, 85), (30, 30, 85), (-1, 60, 85), (30, 60, 101)])
def test_thresholds_must_be_in_order(levels):
    with pytest.raises(ValueError):
        Thresholds(*levels)
