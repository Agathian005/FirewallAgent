"""The agent's only way out: HTTP requests to the firewall, signed with the agent's key."""

import time
from dataclasses import dataclass
from typing import Any, Self

import httpx

from demo_agent.planner import ToolProposal


@dataclass(frozen=True)
class AgentTask:
    task_id: str
    session_id: str
    description: str


@dataclass(frozen=True)
class ToolCallOutcome:
    call_id: str
    status: str
    output: dict[str, Any] | None
    error: str | None


class FirewallClient:
    def __init__(
        self, base_url: str, agent_key: str, approval_wait: float = 0, poll_every: float = 2
    ) -> None:
        """approval_wait: how many seconds to wait for a person when a call is paused."""
        self._approval_wait = approval_wait
        self._poll_every = poll_every
        self._http = httpx.Client(
            base_url=f"{base_url.rstrip('/')}/api/v1",
            headers={"Authorization": f"Bearer {agent_key}"},
            timeout=30,
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self._http.close()

    def get_task(self, task_id: str) -> AgentTask:
        data = self._request("GET", f"/tasks/{task_id}")
        return AgentTask(data["task_id"], data["session_id"], data["description"])

    def list_tools(self) -> list[dict[str, Any]]:
        return self._request("GET", "/tools")

    def call_tool(self, session_id: str, proposal: ToolProposal) -> ToolCallOutcome:
        data = self._request(
            "POST",
            "/tool-calls",
            {
                "session_id": session_id,
                "tool_name": proposal.tool_name,
                "operation": proposal.operation,
                "arguments": proposal.arguments,
            },
        )
        deadline = time.monotonic() + self._approval_wait
        while data["status"] == "awaiting_approval" and time.monotonic() < deadline:
            time.sleep(self._poll_every)
            data = self._request("POST", f"/tool-calls/{data['call_id']}/resume")
        error = data["error"]
        return ToolCallOutcome(
            data["call_id"],
            data["status"],
            data["output"],
            f"{error['code']}: {error['message']}" if error else None,
        )

    def submit_result(self, task_id: str, text: str) -> None:
        self._request("POST", f"/tasks/{task_id}/result", {"result": text})

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        response = self._http.request(method, path, json=body)
        response.raise_for_status()
        return response.json()
