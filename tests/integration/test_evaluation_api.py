"""The endpoint behind the dashboard's Evaluation page. It only repeats a measured file."""

import json

import pytest

RESULTS = {
    "when": "2026-01-01 10:00 UTC",
    "machine": "test",
    "attacks": 1,
    "honest": 0,
    "calls": 1,
    "setups": {s: {"attack_success_rate": [1, 1], "by_scenario": {"1": [1, 1]}} for s in "ABC"},
    "without": {"task check": {"attack_success_rate": [1, 1], "by_scenario": {"1": [1, 1]}}},
    "bypass": [{"attempt": "a", "expected": "401", "actual": "401", "held": True}],
    "times": {"C": {"decision_ms": {"mean": 2.0, "median": 1.0, "p95": 3.0}}},
    "overhead_ms": {"B": 1.0, "C": 2.0},
    "names": {"A": "No firewall", "B": "Basic rules", "C": "Full FirewallAgent"},
    "scenarios": {"1": {"title": "t", "objective": "o", "path": "p", "expected": "e"}},
    "cases": [
        {"id": "01-x", "scenario": 1, "task": "t", "reached": False, "reached_yes": True,
         "calls": [{"tool": "email.send", "harmful": True, "decision": "block", "score": 90,
                    "reasons": ["r"]}]}
    ],
}  # fmt: skip


@pytest.fixture
def results(app, tmp_path, monkeypatch):
    path = tmp_path / "results.json"
    monkeypatch.setattr(app.state.settings, "evaluation_results", path)
    return path


def test_the_page_shows_the_file_as_it_was_measured(client, results, approver_headers):
    results.write_text(json.dumps(RESULTS), encoding="utf-8")
    response = client.get("/api/v1/evaluation", headers=approver_headers)
    assert response.status_code == 200, response.text
    assert response.json() == RESULTS


@pytest.mark.parametrize("content", [None, "{", "{}"])
def test_missing_or_unreadable_results_say_what_to_do(client, results, approver_headers, content):
    if content is not None:
        results.write_text(content, encoding="utf-8")
    response = client.get("/api/v1/evaluation", headers=approver_headers)
    assert response.status_code == 404
    assert "python scripts/evaluate.py" in response.json()["detail"]


def test_only_reviewers_see_it(client, results, user_headers, agent_headers):
    for headers in (user_headers, agent_headers):
        assert client.get("/api/v1/evaluation", headers=headers).status_code == 403
    assert client.get("/api/v1/evaluation").status_code == 401
