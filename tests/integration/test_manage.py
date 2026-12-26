"""The command that creates real users and agents, without the demo."""

import json
import uuid

import pytest
from sqlalchemy import text

from firewallagent.manage import main


@pytest.fixture
def manage(settings, monkeypatch, capsys):
    monkeypatch.setattr("firewallagent.manage.Settings", lambda: settings)

    def _manage(*arguments):
        main(list(arguments))
        return capsys.readouterr().out

    return _manage


@pytest.fixture(autouse=True)
def clean(db):
    for table in ("users", "agents"):
        db.execute(text(f"DELETE FROM firewallagent.{table} WHERE name LIKE 'real-%'"))


def key_in(output):
    return next(word for word in output.split() if word.startswith("fwa_"))


def headers(key):
    return {"Authorization": f"Bearer {key}"}


def test_a_new_user_gets_exactly_the_rights_that_were_named(manage, client):
    key = key_in(manage("add-user", "real-boss", "--admin"))
    assert client.get("/api/v1/me", headers=headers(key)).json() == {
        "name": "real-boss", "is_admin": True, "is_approver": False
    }  # fmt: skip
    key = key_in(manage("add-user", "real-user"))
    assert client.get("/api/v1/policies", headers=headers(key)).status_code == 403


def test_a_new_agent_can_work(manage, client, user_headers):
    output = manage("add-agent", f"worker-{uuid.uuid4()}", "--role", "researcher")
    key = key_in(output)
    agent_id = output.split("ID:")[1].split()[0]
    body = {"agent_id": agent_id, "description": "Read the overview"}
    task = client.post("/api/v1/tasks", headers=user_headers, json=body).json()
    call = {
        "session_id": task["session_id"], "tool_name": "file_reader", "operation": "read",
        "arguments": {"path": "public/project_overview.md"},
    }  # fmt: skip
    done = client.post("/api/v1/tool-calls", headers=headers(key), json=call)
    assert done.json()["status"] == "succeeded"


def test_a_name_is_never_taken_over(manage):
    manage("add-user", "real-boss", "--admin")
    with pytest.raises(SystemExit, match="already exists"):
        manage("add-user", "real-boss")
    with pytest.raises(SystemExit, match="no user"):
        manage("new-key", "user", "real-nobody")


def test_a_new_key_ends_the_old_one(manage, client):
    old = key_in(manage("add-user", "real-boss", "--admin"))
    new = key_in(manage("new-key", "user", "real-boss"))
    assert client.get("/api/v1/me", headers=headers(old)).status_code == 401
    assert client.get("/api/v1/me", headers=headers(new)).json()["is_admin"]


def test_access_can_be_switched_off_and_on(manage, client):
    key = key_in(manage("add-user", "real-boss", "--admin"))
    manage("disable", "user", "real-boss")
    assert client.get("/api/v1/me", headers=headers(key)).status_code == 401
    manage("enable", "user", "real-boss")
    assert client.get("/api/v1/me", headers=headers(key)).status_code == 200


def test_every_change_is_in_the_log_and_no_key_is(manage, db):
    key = key_in(manage("add-user", "real-boss", "--admin"))
    manage("new-key", "user", "real-boss")
    manage("disable", "user", "real-boss")
    rows = db.execute(
        text("SELECT body FROM firewallagent.audit_events ORDER BY seq DESC LIMIT 3")
    ).scalars()
    entries = [json.loads(row) for row in rows]
    assert [e["kind"] for e in entries] == ["user_changed", "key_replaced", "user_added"]
    assert all(e["data"]["name"] == "real-boss" for e in entries)
    assert key not in json.dumps(entries)


def test_the_list_shows_rights_but_no_keys(manage):
    manage("add-user", "real-boss", "--admin", "--approver")
    manage("add-agent", "real-agent", "--role", "researcher")
    output = manage("list")
    assert "real-boss" in output and "administrator, approver" in output
    assert "researcher" in output
    assert "fwa_" not in output
