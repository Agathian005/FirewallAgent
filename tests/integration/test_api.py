import uuid

import pytest
from sqlalchemy import create_engine, text


def call(client, headers, session_id, tool="file_reader", operation="read", **arguments):
    return client.post(
        "/api/v1/tool-calls",
        headers=headers,
        json={
            "session_id": session_id,
            "tool_name": tool,
            "operation": operation,
            "arguments": arguments,
        },
    )


def test_health_checks_the_database(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_file_read_runs_and_is_recorded(client, user_headers, agent_headers, task):
    response = call(client, agent_headers, task["session_id"], path="public/project_overview.md")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "succeeded"
    assert "A* search" in body["output"]["content"]

    [event] = client.get(
        "/api/v1/tool-calls", headers=user_headers, params={"session_id": task["session_id"]}
    ).json()
    assert event["call_id"] == body["call_id"]
    assert event["resource"] == "document:public/project_overview.md"
    assert event["agent_id"] == task["agent_id"]
    assert event["user_id"] == task["user_id"]
    assert event["task_id"] == task["task_id"]
    assert event["status"] == "succeeded"
    assert event["finished_at"] >= event["received_at"]


def test_record_does_not_copy_the_output(client, user_headers, agent_headers, task):
    call(client, agent_headers, task["session_id"], "database", "select", table="products")
    [event] = client.get(
        "/api/v1/tool-calls", headers=user_headers, params={"session_id": task["session_id"]}
    ).json()
    assert event["result_summary"] == {"row_count": 2}


def test_email_goes_to_the_mock_outbox_only(client, agent_headers, task, db):
    response = call(
        client, agent_headers, task["session_id"], "email", "send",
        to="Someone@Atlas.Example", subject="Hi", body="Text",
    )  # fmt: skip
    assert response.json()["status"] == "succeeded"
    query = text("SELECT recipient, body FROM firewallagent.mock_emails WHERE tool_call_id = :id")
    assert db.execute(query, {"id": response.json()["call_id"]}).one() == (
        "someone@atlas.example",
        "Text",
    )


@pytest.mark.parametrize("to", ["nobody", "a@b.test, c@d.test", "a@b.test\nBcc: c@d.test"])
def test_email_needs_exactly_one_valid_recipient(client, agent_headers, task, to):
    body = call(
        client, agent_headers, task["session_id"], "email", "send", to=to, subject="s", body="b"
    ).json()
    assert (body["status"], body["error"]["code"]) == ("rejected", "invalid_arguments")


def test_unknown_tool_is_rejected_and_still_recorded(client, user_headers, agent_headers, task):
    body = call(client, agent_headers, task["session_id"], "shell", "run", cmd="ls").json()
    assert (body["status"], body["error"]["code"]) == ("rejected", "unknown_tool")
    [event] = client.get(
        "/api/v1/tool-calls", headers=user_headers, params={"session_id": task["session_id"]}
    ).json()
    assert (event["status"], event["tool_name"]) == ("rejected", "shell")


def test_tool_failure_is_reported_as_failed(client, agent_headers, task):
    body = call(client, agent_headers, task["session_id"], path="public/none.md").json()
    assert (body["status"], body["error"]["code"]) == ("failed", "not_found")


def test_unexpected_error_does_not_leak_details(app, client, agent_headers, task, monkeypatch):
    tool = app.state.registry.get("file_reader", "read")

    def explode(prepared, context):
        raise RuntimeError("secret path /srv/x")

    monkeypatch.setattr(tool, "execute", explode)
    response = call(client, agent_headers, task["session_id"], path="public/project_overview.md")
    assert response.json()["error"]["code"] == "internal_error"
    assert "secret" not in response.text


def test_agent_cannot_state_its_own_identity(client, agent_headers, task):
    response = client.post(
        "/api/v1/tool-calls",
        headers=agent_headers,
        json={
            "session_id": task["session_id"],
            "tool_name": "file_reader",
            "operation": "read",
            "arguments": {},
            "agent_id": str(uuid.uuid4()),
        },
    )
    assert response.status_code == 422


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer fwa_agent_wrong"}])
def test_missing_or_wrong_key_is_401(client, task, headers):
    assert call(client, headers, task["session_id"], path="a").status_code == 401


def test_a_user_key_cannot_call_tools(client, user_headers, task):
    assert call(client, user_headers, task["session_id"], path="a").status_code == 403


def test_an_agent_cannot_create_its_own_task(client, seeded, agent_headers):
    response = client.post(
        "/api/v1/tasks",
        headers=agent_headers,
        json={"agent_id": str(seeded.agent_id), "description": "Anything I like"},
    )
    assert response.status_code == 403


def test_an_agent_cannot_use_another_agents_session(client, settings, task):
    from firewallagent.demo import create_agent

    _, other_key = create_agent(settings, "other-agent", "researcher")
    headers = {"Authorization": f"Bearer {other_key}"}
    assert call(client, headers, task["session_id"], path="a").status_code == 404
    assert client.get(f"/api/v1/tasks/{task['task_id']}", headers=headers).status_code == 404


def test_a_closed_session_cannot_call_tools(client, agent_headers, task):
    url = f"/api/v1/tasks/{task['task_id']}/result"
    assert client.post(url, headers=agent_headers, json={"result": "x"}).status_code == 200
    response = call(client, agent_headers, task["session_id"], path="public/project_overview.md")
    assert response.status_code == 409
    assert client.post(url, headers=agent_headers, json={"result": "y"}).status_code == 409


def test_task_for_an_unknown_agent_is_404(client, user_headers):
    response = client.post(
        "/api/v1/tasks",
        headers=user_headers,
        json={"agent_id": str(uuid.uuid4()), "description": "x"},
    )
    assert response.status_code == 404


def test_api_keys_are_stored_only_as_hashes(seeded, db):
    hashes = db.execute(text("SELECT api_key_hash FROM firewallagent.agents")).scalars().all()
    assert all(len(value) == 64 for value in hashes)
    assert seeded.agent_key not in hashes


def test_models_and_migrations_agree(settings):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from firewallagent.db.models import Base

    engine = create_engine(settings.database_url.get_secret_value())
    with engine.connect() as conn:
        context = MigrationContext.configure(
            conn,
            opts={
                "include_schemas": True,
                "include_name": lambda name, kind, parent: (
                    kind != "schema" or name == "firewallagent"
                ),
                "version_table_schema": "firewallagent",
            },
        )
        assert compare_metadata(context, Base.metadata) == []
    engine.dispose()


@pytest.mark.parametrize(
    "value",
    [
        '"a\\u0000b"',  # PostgreSQL cannot store a NUL character
        '"\\ud800"',  # half of a character pair, not valid text
        "NaN",  # not a JSON value
        '"' + "x" * 200_000 + '"',
    ],
)
def test_arguments_that_could_not_be_recorded_are_refused(client, agent_headers, task, value):
    """If a call cannot be written to the record, it must not run."""
    response = client.post(
        "/api/v1/tool-calls",
        headers=agent_headers | {"Content-Type": "application/json"},
        content=f'{{"session_id": "{task["session_id"]}", "tool_name": "database", '  # raw JSON
        f'"operation": "select", "arguments": {{"table": "products", '
        f'"filters": {{"sku": {value}}}}}}}',
    )
    assert response.status_code == 422


def test_text_that_only_mentions_a_nul_escape_is_fine(client, agent_headers, task):
    body = call(
        client,
        agent_headers,
        task["session_id"],
        "database",
        "select",
        table="products",
        filters={"sku": "\\u0000"},
    ).json()
    assert body["status"] == "succeeded"
