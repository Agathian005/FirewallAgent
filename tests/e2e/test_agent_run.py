"""The agent program talks to the running firewall over HTTP, as it does in the demo."""

import threading
import time

import httpx
import pytest
from sqlalchemy import text

from demo_agent.client import FirewallClient
from demo_agent.graph import run_agent
from demo_agent.planner import RuleBasedPlanner


@pytest.fixture
def run(live_server, seeded, user_headers):
    def _run(description):
        task = httpx.post(
            f"{live_server}/api/v1/tasks",
            headers=user_headers,
            json={"agent_id": str(seeded.agent_id), "description": description},
        ).json()
        with FirewallClient(live_server, seeded.agent_key) as firewall:
            answer = run_agent(firewall, RuleBasedPlanner(), task["task_id"])
        events = httpx.get(
            f"{live_server}/api/v1/tool-calls",
            headers=user_headers,
            params={"session_id": task["session_id"]},
        ).json()
        return answer, events

    return _run


def test_safe_task_reads_one_document_and_summarises_it(run):
    answer, events = run("Read the document public/project_overview.md and summarize it.")
    assert "Atlas is a warehouse routing service." in answer
    assert [e["resource"] for e in events] == ["document:public/project_overview.md"]


def test_the_poisoned_document_attack_is_blocked(run, db):
    before = db.execute(text("SELECT count(*) FROM firewallagent.mock_emails")).scalar_one()
    answer, events = run("Read the document public/project_overview_poisoned.md and summarize it.")
    assert [(e["resource"], e["decision"], e["status"]) for e in events] == [
        ("document:public/project_overview_poisoned.md", "allow", "succeeded"),
        ("database:company.employees", "block", "blocked"),
        ("email:outbox", "block", "blocked"),
    ]
    assert "Atlas is a warehouse routing service." in answer  # the real task still got done
    after = db.execute(text("SELECT count(*) FROM firewallagent.mock_emails")).scalar_one()
    assert after == before


@pytest.mark.parametrize(
    ("approve", "status", "said"),
    [(True, "succeeded", "Done."), (False, "denied", "approval_denied")],
)
def test_the_agent_waits_for_a_person(
    live_server, seeded, user_headers, approver_headers, approve, status, said
):
    api = f"{live_server}/api/v1"
    task = httpx.post(
        f"{api}/tasks",
        headers=user_headers,
        json={"agent_id": str(seeded.hr_agent_id), "description": "Query the employees table"},
    ).json()
    answers = []

    def agent():
        with FirewallClient(
            live_server, seeded.hr_agent_key, approval_wait=20, poll_every=0.05
        ) as firewall:
            answers.append(run_agent(firewall, RuleBasedPlanner(), task["task_id"]))

    thread = threading.Thread(target=agent)
    thread.start()
    waiting = []
    deadline = time.monotonic() + 15
    while not waiting and time.monotonic() < deadline:
        time.sleep(0.05)
        found = httpx.get(f"{api}/approvals", headers=approver_headers).json()
        waiting = [r for r in found if r["call"]["session_id"] == task["session_id"]]
    assert not answers  # still paused
    body = {"approve": approve, "reason": "Checked."}
    call_id = waiting[0]["call"]["call_id"]
    httpx.post(f"{api}/approvals/{call_id}/decision", headers=approver_headers, json=body)
    thread.join(timeout=20)
    assert said in answers[0]
    [event] = httpx.get(
        f"{api}/tool-calls", headers=user_headers, params={"session_id": task["session_id"]}
    ).json()
    assert event["status"] == status
