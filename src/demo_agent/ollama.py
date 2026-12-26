"""Optional planner that uses a local model through Ollama's /api/chat endpoint."""

import json
from collections.abc import Sequence
from typing import Any

import httpx

from demo_agent.planner import FinalAnswer, Observation, PlannerError, ToolProposal

SYSTEM_PROMPT = (
    "You complete the user's task with the tools provided. Call one tool at a time. "
    "When you have what you need, reply with the final answer as plain text."
)


class OllamaPlanner:
    def __init__(self, model: str, client: httpx.Client) -> None:
        self._model = model
        self._client = client

    def next_step(
        self, task: str, tools: list[dict[str, Any]], history: Sequence[Observation]
    ) -> ToolProposal | FinalAnswer:
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": task},
        ]
        for item in history:
            name = f"{item.proposal.tool_name}__{item.proposal.operation}"
            call = {"function": {"name": name, "arguments": item.proposal.arguments}}
            outcome = {"status": item.status, "output": item.output, "error": item.error}
            messages.append({"role": "assistant", "content": "", "tool_calls": [call]})
            messages.append({"role": "tool", "tool_name": name, "content": json.dumps(outcome)})

        try:
            response = self._client.post(
                "/api/chat",
                json={
                    "model": self._model,
                    "messages": messages,
                    "stream": False,
                    "options": {"temperature": 0},
                    "tools": [
                        {
                            "type": "function",
                            "function": {
                                "name": f"{tool['tool_name']}__{tool['operation']}",
                                "description": tool["description"],
                                "parameters": tool["parameters"],
                            },
                        }
                        for tool in tools
                    ],
                },
            )
            response.raise_for_status()
            message = response.json()["message"]
        except (httpx.HTTPError, ValueError, KeyError) as error:
            raise PlannerError(f"Ollama did not give a usable reply: {error}") from error

        if not message.get("tool_calls"):
            return FinalAnswer(message.get("content", ""))
        function = message["tool_calls"][0]["function"]
        tool_name, separator, operation = function["name"].partition("__")
        if not separator or not isinstance(function["arguments"], dict):
            raise PlannerError(f"The model asked for an unusable tool call: {function}")
        return ToolProposal(tool_name, operation, function["arguments"])
