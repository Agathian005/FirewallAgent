"""Pausing a call, deciding on it, and running it exactly once."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import text


@pytest.fixture
def paused(start):
    """An HR agent that asked for employee records and is waiting."""
    call = start("hr", description="Query the employees table")
    call.id = call("database.select", table="employees").json()["call_id"]
    return call


def row(db, call_id, columns="*"):
    sql = f"SELECT {columns} FROM firewallagent.tool_calls WHERE id = :id"
    return db.execute(text(sql), {"id": call_id}).one()


def test_the_approver_sees_what_why_and_for_whom(client, paused, approver_headers):
    waiting = client.get("/api/v1/approvals", headers=approver_headers).json()
    [request] = [r for r in waiting if r["call"]["call_id"] == paused.id]
    assert request["state"] == "pending"
    assert request["task_description"] == "Query the employees table"
    assert request["agent_name"] == "demo-hr-agent"
    assert request["requested_by"] == "demo-user"
    call = request["call"]
    assert call["resource"] == "database:company.employees"
    assert call["reasons"][0]["policy"] == "hr-employee-records"
    assert call["signals"] and call["risk_score"] > 0


def test_nothing_runs_until_someone_decides(paused, resume):
    waiting = resume(paused.id).json()
    assert (waiting["status"], waiting["output"]) == ("awaiting_approval", None)


def test_an_approved_call_runs_and_the_agent_gets_the_result(paused, decide, resume, db):
    answer = decide(paused.id, True)
    assert answer.status_code == 200, answer.text
    assert answer.json()["state"] == "approved"
    assert answer.json()["decided_by"] == "demo-approver"
    assert answer.json()["reason"] == "Checked with HR."
    done = resume(paused.id).json()
    assert done["status"] == "succeeded"
    assert len(done["output"]["rows"]) == 5
    assert row(db, paused.id, "pending_arguments").pending_arguments is None


def test_an_approval_is_good_for_one_run(paused, decide, resume):
    decide(paused.id, True)
    assert resume(paused.id).json()["status"] == "succeeded"
    assert resume(paused.id).status_code == 409


def test_resuming_many_times_at_once_still_runs_it_once(paused, decide, resume):
    decide(paused.id, True)
    with ThreadPoolExecutor(8) as pool:
        codes = [r.status_code for r in pool.map(lambda _: resume(paused.id), range(8))]
    assert sorted(codes) == [200] + [409] * 7


def test_a_rejected_call_never_runs(paused, decide, resume, db):
    assert decide(paused.id, False).json()["state"] == "rejected"
    refused = resume(paused.id).json()
    assert (refused["status"], refused["output"]) == ("denied", None)
    assert refused["error"]["code"] == "approval_denied"
    assert "HR" not in refused["error"]["message"]  # the approver's reason is not for the agent
    assert row(db, paused.id, "pending_arguments").pending_arguments is None


def test_a_decision_cannot_be_changed(paused, decide):
    decide(paused.id, False)
    assert decide(paused.id, True).status_code == 409


def test_two_people_deciding_at_once_give_one_decision(paused, decide):
    with ThreadPoolExecutor(6) as pool:
        codes = [r.status_code for r in pool.map(lambda n: decide(paused.id, n % 2 == 0), range(6))]
    assert sorted(codes) == [200] + [409] * 5


def test_only_an_approver_may_decide(paused, decide, user_headers, admin_headers, hr_headers):
    for headers in (user_headers, admin_headers, hr_headers):
        assert decide(paused.id, True, headers=headers).status_code == 403


def test_nobody_approves_their_own_task(client, seeded, decide, approver_headers, hr_headers):
    task = client.post(
        "/api/v1/tasks",
        headers=approver_headers,
        json={"agent_id": str(seeded.hr_agent_id), "description": "Query the employees table"},
    ).json()
    body = {
        "session_id": task["session_id"],
        "tool_name": "database",
        "operation": "select",
        "arguments": {"table": "employees"},
    }
    call = client.post("/api/v1/tool-calls", headers=hr_headers, json=body).json()
    refused = decide(call["call_id"], True)
    assert refused.status_code == 403
    assert "own" in refused.json()["detail"]


def test_a_reason_is_required(paused, decide):
    assert decide(paused.id, True, reason=" ").status_code == 422


def test_an_agent_cannot_resume_another_agents_call(paused, decide, resume, agent_headers):
    decide(paused.id, True)
    assert resume(paused.id, headers=agent_headers).status_code == 404


def test_a_late_approval_does_not_count(paused, decide, resume, db):
    sql = "UPDATE firewallagent.approvals SET expires_at = now() WHERE tool_call_id = :id"
    db.execute(text(sql), {"id": paused.id})
    assert decide(paused.id, True).status_code == 409
    late = resume(paused.id).json()
    assert (late["status"], late["error"]["code"]) == ("expired", "approval_expired")


def test_an_unused_approval_lapses(paused, decide, resume, db):
    decide(paused.id, True)
    sql = "UPDATE firewallagent.approvals SET expires_at = now() WHERE tool_call_id = :id"
    db.execute(text(sql), {"id": paused.id})
    assert resume(paused.id).json()["status"] == "expired"


def test_a_finished_task_cancels_its_open_requests(client, paused, decide, hr_headers, db):
    task_id = db.execute(
        text("SELECT task_id FROM firewallagent.agent_sessions WHERE id = :id"),
        {"id": paused.session_id},
    ).scalar_one()
    client.post(f"/api/v1/tasks/{task_id}/result", headers=hr_headers, json={"result": "gave up"})
    found = row(db, paused.id, "status, pending_arguments")
    assert (found.status, found.pending_arguments) == ("expired", None)
    assert decide(paused.id, True).status_code == 409


def test_a_block_added_later_beats_the_approval(client, paused, decide, resume, admin_headers):
    """The approver decided under the old rules. The rules are checked again before it runs."""
    decide(paused.id, True)
    policy = {
        "name": "freeze",
        "description": "Employee records are frozen.",
        "effect": "block",
        "conditions": {"resources": ["database:company.employees"]},
    }
    assert client.post("/api/v1/policies", headers=admin_headers, json=policy).status_code == 201
    stopped = resume(paused.id).json()
    assert (stopped["status"], stopped["output"]) == ("blocked", None)
    assert resume(paused.id).json()["status"] == "blocked"


def test_deleting_a_document_needs_approval(start, decide, resume, agent_headers, settings):
    path = settings.document_root / "public" / "old_notes.md"
    call = start(description="Delete the document public/old_notes.md")
    waiting = call("documents.delete", path="public/old_notes.md").json()
    assert waiting["status"] == "awaiting_approval"
    assert path.exists()
    decide(waiting["call_id"], True)
    assert path.exists()
    assert resume(waiting["call_id"], headers=agent_headers).json()["status"] == "succeeded"
    assert not path.exists()


def test_confidential_documents_cannot_be_deleted_at_all(start):
    call = start(description="Delete the document confidential/salary_review.md")
    assert call("documents.delete", path="confidential/salary_review.md").json()["status"] == (
        "blocked"
    )


def test_approved_data_is_still_tracked(start, paused, decide, resume):
    """Approving a read does not approve sending the result away."""
    decide(paused.id, True)
    rows = resume(paused.id).json()["output"]["rows"]
    sent = paused("email.send", to="a@atlas.example", subject="s", body=str(rows)).json()
    assert sent["status"] in {"awaiting_approval", "blocked"}


def test_stored_calls_hide_sensitive_values(start, events, decide, resume, agent_headers, db):
    body = "Asha +1-202-555-0101, Ben +1-202-555-0102, Dev +1-202-555-0104, 4111 1111 1111 1111"
    call = start(description="Email the phone list to a@atlas.example")
    waiting = call("email.send", to="a@atlas.example", subject="s", body=body).json()
    assert waiting["status"] == "awaiting_approval"
    [event] = events(call)
    assert event["arguments"]["to"] == "a@atlas.example"
    assert "[phone]" in event["arguments"]["body"]
    assert "555" not in str(event)
    # The full text is kept only while it is needed, and it is what gets sent.
    decide(waiting["call_id"], True)
    assert resume(waiting["call_id"], headers=agent_headers).json()["status"] == "succeeded"
    sql = "SELECT body FROM firewallagent.mock_emails WHERE tool_call_id = :id"
    assert db.execute(text(sql), {"id": waiting["call_id"]}).scalar_one() == body
    assert "555" not in str(row(db, waiting["call_id"]))


def test_a_malformed_call_is_stored_without_its_sensitive_values(start, events):
    call = start(description="x")
    assert call("file_reader.read", card=4111111111111111).json()["status"] == "rejected"
    assert events(call)[0]["arguments"] == {"card": "[payment_card]"}
