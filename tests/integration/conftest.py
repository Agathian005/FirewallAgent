"""Fixtures for making tool calls as a demo agent."""

import pytest


@pytest.fixture
def start(client, seeded, user_headers):
    """Create a task and return a function that makes tool calls inside it."""

    def _start(agent="researcher", **task_fields):
        agent_id, key = {
            "researcher": (seeded.agent_id, seeded.agent_key),
            "hr": (seeded.hr_agent_id, seeded.hr_agent_key),
        }[agent]
        created = client.post(
            "/api/v1/tasks",
            headers=user_headers,
            json={"agent_id": str(agent_id), "description": "x"} | task_fields,
        )
        assert created.status_code == 201, created.text
        session_id = created.json()["session_id"]

        def call(tool, **arguments):
            name, operation = tool.split(".")
            return client.post(
                "/api/v1/tool-calls",
                headers={"Authorization": f"Bearer {key}"},
                json={
                    "session_id": session_id,
                    "tool_name": name,
                    "operation": operation,
                    "arguments": arguments,
                },
            )

        call.session_id = session_id
        return call

    return _start


@pytest.fixture
def events(client, user_headers):
    return lambda call: client.get(
        "/api/v1/tool-calls", headers=user_headers, params={"session_id": call.session_id}
    ).json()


@pytest.fixture
def decide(client, approver_headers):
    """Answer an approval request."""

    def _decide(call_id, approve, headers=None, reason="Checked with HR."):
        return client.post(
            f"/api/v1/approvals/{call_id}/decision",
            headers=headers or approver_headers,
            json={"approve": approve, "reason": reason},
        )

    return _decide


@pytest.fixture
def resume(client, hr_headers):
    return lambda call_id, headers=None: client.post(
        f"/api/v1/tool-calls/{call_id}/resume", headers=headers or hr_headers
    )
