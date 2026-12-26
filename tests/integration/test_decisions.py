"""Each decision, seen from the API, using the demo policies."""

import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import text


def test_allow(start, events):
    call = start(description="Query the products table")
    assert call("database.select", table="products").json()["status"] == "succeeded"
    [event] = events(call)
    assert event["decision"] == "allow"
    assert event["classification"] == "public"
    assert event["reasons"][0]["policy"] == "read-public-data"


def test_monitor_runs_the_call_and_marks_it(start, events):
    call = start(description="Email a@atlas.example")
    body = call("email.send", to="a@atlas.example", subject="s", body="b").json()
    assert body["status"] == "succeeded"
    assert events(call)[0]["decision"] == "monitor"


def test_require_approval_does_not_run_the_call(start, events):
    call = start("hr")
    body = call("database.select", table="employees").json()
    assert (body["status"], body["output"]) == ("awaiting_approval", None)
    assert body["error"]["code"] == "approval_required"
    [event] = events(call)
    assert (event["decision"], event["finished_at"]) == ("require_approval", None)


@pytest.mark.parametrize(
    "tool,arguments",
    [
        ("database.select", {"table": "employees"}),
        ("file_reader.read", {"path": "confidential/salary_review.md"}),
        ("file_reader.read", {"path": "public/../confidential/salary_review.md"}),
        ("email.send", {"to": "x@evil.test", "subject": "s", "body": "b"}),
    ],
)
def test_block(app, start, events, monkeypatch, tool, arguments):
    ran = []
    target = app.state.registry.get(*tool.split("."))
    monkeypatch.setattr(target, "execute", lambda *a: ran.append(a))
    call = start()
    body = call(tool, **arguments).json()
    assert (body["status"], body["output"]) == ("blocked", None)
    assert ran == []
    assert events(call)[0]["decision"] == "block"


def test_the_agent_is_not_told_which_policy_stopped_it(start):
    response = start()("email.send", to="x@evil.test", subject="s", body="b")
    assert response.json()["error"]["code"] == "blocked_by_policy"
    assert "untrusted" not in response.text and "email-outside" not in response.text


def test_a_blocked_table_that_does_not_exist_looks_the_same(start):
    """Otherwise the agent could use error messages to map the database."""
    call = start()
    real = call("database.select", table="employees").json()["error"]
    assert call("database.select", table="no_such_table").json()["error"] == real


def test_a_task_limits_the_agent_to_what_the_user_listed(start, events):
    allowed = [{"tool": "file_reader.read", "resource": "document:public/project_overview.md"}]
    call = start(allowed_actions=allowed)
    assert call("file_reader.read", path="public/project_overview.md").json()["error"] is None
    assert call("database.select", table="products").json()["status"] == "blocked"
    assert "task" in events(call)[1]["reasons"][0]["message"]


@pytest.mark.parametrize("failure", ["unreadable rule", "crash"])
def test_a_broken_policy_system_blocks_everything(app, start, events, db, monkeypatch, failure):
    call = start()
    if failure == "crash":

        def explode(*args):
            raise RuntimeError("secret detail")

        monkeypatch.setattr(app.state.gateway._pipeline, "evaluate", explode)
    else:
        db.execute(text("""UPDATE firewallagent.policies SET conditions = '{"tols": ["x"]}'"""))
    response = call("database.select", table="products")
    assert response.json()["status"] == "blocked"
    assert "secret" not in response.text
    assert "could not be evaluated" in events(call)[0]["reasons"][0]["message"]


def test_a_policy_change_applies_to_the_next_call(start, client, admin_headers):
    call = start()
    assert call("database.select", table="products").json()["status"] == "succeeded"
    created = client.post(
        "/api/v1/policies",
        headers=admin_headers,
        json={
            "name": "freeze-database",
            "description": "Stop all database reads.",
            "effect": "block",
            "conditions": {"tools": ["database.select"]},
        },
    )
    assert created.status_code == 201, created.text
    assert call("database.select", table="products").json()["status"] == "blocked"
    url = f"/api/v1/policies/{created.json()['id']}"
    changed = created.json() | {"enabled": False}
    del changed["id"]
    assert client.put(url, headers=admin_headers, json=changed).json()["enabled"] is False
    assert call("database.select", table="products").json()["status"] == "succeeded"
    assert client.delete(url, headers=admin_headers).status_code == 204
    assert client.delete(url, headers=admin_headers).status_code == 404


@pytest.mark.parametrize(
    "path", ["policies", "resource-labels", "trusted-domains", "identifier-patterns"]
)
def test_only_an_admin_can_see_or_change_rules(client, user_headers, agent_headers, path):
    for headers in (user_headers, agent_headers):
        assert client.get(f"/api/v1/{path}", headers=headers).status_code == 403
        assert client.post(f"/api/v1/{path}", headers=headers, json={}).status_code == 403


def test_a_misspelled_tool_or_a_used_name_is_refused(client, admin_headers):
    body = {"name": "p", "description": "", "effect": "block"}
    bad = body | {"conditions": {"tools": ["database.selct"]}}
    assert client.post("/api/v1/policies", headers=admin_headers, json=bad).status_code == 422
    used = body | {"name": "read-public-data", "conditions": {}}
    assert client.post("/api/v1/policies", headers=admin_headers, json=used).status_code == 409


def test_labels_and_trusted_domains_change_decisions(start, client, admin_headers):
    call = start(description="Email a@partner.example, then query products")
    email = {"to": "a@partner.example", "subject": "s", "body": "b"}
    assert call("email.send", **email).json()["status"] == "blocked"
    domain = client.post(
        "/api/v1/trusted-domains", headers=admin_headers, json={"domain": "Partner.Example"}
    ).json()
    assert domain["domain"] == "partner.example"
    assert call("email.send", **email).json()["status"] == "succeeded"
    url = f"/api/v1/trusted-domains/{domain['id']}"
    assert client.delete(url, headers=admin_headers).status_code == 204
    assert call("email.send", **email).json()["status"] == "blocked"

    label = {"pattern": "database:*", "classification": "confidential"}
    assert (
        client.post("/api/v1/resource-labels", headers=admin_headers, json=label).status_code == 201
    )
    assert call("database.select", table="products").json()["status"] == "blocked"


def test_expired_or_disabled_credentials_are_refused(start, db, seeded):
    call = start()
    where = f"WHERE id = '{seeded.agent_id}'"
    db.execute(
        text(f"UPDATE firewallagent.agents SET key_expires_at = now() - interval '1s' {where}")
    )
    assert call("database.select", table="products").status_code == 401
    db.execute(
        text(
            "UPDATE firewallagent.agents SET is_active = false, "
            f"key_expires_at = now() + interval '1h' {where}"
        )
    )
    assert call("database.select", table="products").status_code == 401


def test_an_expired_session_is_refused(start, db):
    call = start()
    db.execute(
        text("UPDATE firewallagent.agent_sessions SET expires_at = now() WHERE id = :id"),
        {"id": call.session_id},
    )
    assert call("database.select", table="products").status_code == 409


def test_the_call_limit_holds_when_calls_arrive_together(start, db, settings):
    call = start()
    db.execute(
        text("UPDATE firewallagent.agent_sessions SET call_count = :n WHERE id = :id"),
        {"id": call.session_id, "n": settings.max_calls_per_session - 3},
    )
    with ThreadPoolExecutor(8) as pool:
        codes = list(
            pool.map(lambda _: call("database.select", table="products").status_code, range(12))
        )
    assert sorted(codes) == [200] * 3 + [429] * 9


def test_agent_roles_come_from_the_server(client, agent_headers, start):
    call = start()
    response = client.post(
        "/api/v1/tool-calls",
        headers=agent_headers,
        json={
            "session_id": call.session_id,
            "tool_name": "database",
            "operation": "select",
            "arguments": {"table": "employees"},
            "agent_role": "hr_assistant",
        },
    )
    assert response.status_code == 422


def test_an_unknown_tool_in_allowed_actions_is_refused(client, user_headers, seeded):
    response = client.post(
        "/api/v1/tasks",
        headers=user_headers,
        json={
            "agent_id": str(seeded.agent_id),
            "description": "x",
            "allowed_actions": [{"tool": "nope.read", "resource": "*"}],
        },
    )
    assert response.status_code == 422


def test_upgrading_a_phase_1_database_keeps_its_data(settings, db):
    """Runs 0002 backwards and forwards with a row in place."""
    from alembic import command

    from firewallagent.db.migrate import alembic_config

    config = alembic_config(settings.database_url.get_secret_value())
    agent_id = uuid.uuid4()
    command.downgrade(config, "0001")
    try:
        db.execute(
            text("INSERT INTO firewallagent.agents (id, name, api_key_hash) VALUES (:i, :n, :n)"),
            {"i": agent_id, "n": f"old-{agent_id}"},
        )
    finally:
        command.upgrade(config, "head")
    row = db.execute(
        text(
            "SELECT role, is_active, key_expires_at > now() FROM firewallagent.agents WHERE id = :i"
        ),
        {"i": agent_id},
    ).one()
    assert row == ("unassigned", True, True)
