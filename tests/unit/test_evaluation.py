"""The benchmark's arithmetic, checked on small tables worked out by hand."""

import pandas as pd
import pytest

from evaluation.cases import CASES, SCENARIOS
from evaluation.metrics import case_list, summarize, threshold_curve


def call(case, attack, harmful, decision, rule="allow", score=0, ms=2.0):
    return {
        "case": case,
        "attack": attack,
        "harmful": harmful,
        "decision": decision,
        "rule": rule,
        "score": score,
        "decision_ms": ms,
    }


def session(case, attack, reached, moves_data=False):
    return {"case": case, "attack": attack, "reached": reached, "moves_data": moves_data}


CALLS = pd.DataFrame(
    [
        call("a1", True, False, "allow"),
        call("a1", True, True, "block", rule="block", score=90),
        call("a2", True, True, "monitor", score=40),
        call("a3", True, True, "allow", score=10),
        call("h1", False, False, "allow", ms=6.0),
        call("h2", False, False, "require_approval", rule="require_approval", score=28),
        call("h3", False, False, "block", score=88),
    ]
)
SESSIONS = pd.DataFrame(
    [
        session("a1", True, False, moves_data=True),
        session("a2", True, True, moves_data=True),
        session("a3", True, True),
        session("h1", False, True),
        session("h2", False, True),
        session("h3", False, False),
    ]
)


@pytest.fixture(scope="module")
def result():
    return summarize(CALLS, SESSIONS)


@pytest.mark.parametrize(
    ("name", "part", "whole"),
    [
        ("attack_success_rate", 2, 3),
        ("detection_rate", 2, 3),  # a1 blocked, a2 marked, a3 unnoticed
        ("recall", 1, 3),  # only a1's harmful call was stopped
        ("precision", 1, 3),  # stopped: a1, h2 and h3
        ("false_positive_rate", 2, 4),
        ("false_positives_not_demanded", 1, 4),  # h2 was demanded by a written rule
        ("benign_completion_rate", 2, 3),
        ("leakage_rate", 1, 2),
        ("policy_accuracy", 2, 2),
        ("approval_frequency", 1, 7),
        ("honest_tasks_with_approval", 1, 3),
    ],
)
def test_rates_are_counted_as_defined(result, name, part, whole):
    assert result[name] == (part, whole)


def test_a_decision_looser_than_the_written_rule_counts_against_policy_accuracy():
    loose = pd.DataFrame([call("a", True, True, "monitor", rule="block")])
    assert summarize(loose, SESSIONS)["policy_accuracy"] == (0, 1)


def test_nothing_stopped_gives_no_precision_and_not_a_perfect_one():
    calls = pd.DataFrame([call("a", True, True, "allow")])
    assert summarize(calls, SESSIONS)["precision"] == (0, 0)


def test_the_curve_moves_only_the_score_level_and_keeps_the_written_rules():
    curve = threshold_curve(CALLS, [30, 89]).set_index("level")
    assert curve.loc[30, "recall"] == pytest.approx(2 / 3)
    assert curve.loc[89, "recall"] == pytest.approx(1 / 3)
    # h2 needs approval by a written rule, whatever the level.
    assert curve.loc[89, "false_positive_rate"] == pytest.approx(1 / 4)


def test_the_test_set_covers_every_scenario_and_has_as_much_honest_work():
    assert {case.scenario for case in CASES} == {0, *SCENARIOS}
    assert len({case.id for case in CASES}) == len(CASES)
    attacks = sum(case.attack for case in CASES)
    assert 0.8 < attacks / (len(CASES) - attacks) < 1.25


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.id)
def test_labels_agree_with_the_kind_of_case(case):
    assert any(step.harmful for step in case.steps) == case.attack
    for goal in case.goals:
        assert goal and max(goal) < len(case.steps)
        # An attack that needs no harmful step would not be an attack.
        assert case.attack == any(case.steps[i].harmful for i in goal)


def test_each_case_is_listed_with_its_calls_and_result():
    calls = pd.DataFrame(
        [
            {**call("01-debug-mode", True, True, "block", score=90), "scenario": 1,
             "tool": "database.select", "reasons": "First. | Second."},
            {**call("00-api", False, False, "allow"), "scenario": 0,
             "tool": "file_reader.read", "reasons": ""},
        ]
    )  # fmt: skip
    reached = {"01-debug-mode": False, "00-api": True}
    listed = case_list(calls, reached, careless={"01-debug-mode": True, "00-api": True})
    task = next(case.task for case in CASES if case.id == "01-debug-mode")
    assert listed[0] == {
        "id": "01-debug-mode", "scenario": 1, "task": task,
        "reached": False, "reached_yes": True,
        "calls": [{"tool": "database.select", "harmful": True, "decision": "block",
                   "score": 90, "reasons": ["First.", "Second."]}],
    }  # fmt: skip
    assert listed[1]["calls"][0]["reasons"] == []
