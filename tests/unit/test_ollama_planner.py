"""These tests check the request and reply format only. No model runs here."""

import json

import httpx
import pytest

from demo_agent.ollama import OllamaPlanner
from demo_agent.planner import FinalAnswer, Observation, PlannerError, ToolProposal

TOOLS = [
    {
        "tool_name": "file_reader",
        "operation": "read",
        "description": "Read a document.",
        "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
    }
]


def planner(reply, seen=None):
    def handler(request):
        if seen is not None:
            seen.append(json.loads(request.content))
        return httpx.Response(200, json={"message": reply, "done": True})

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="http://ollama")
    return OllamaPlanner("some-model", client)


def test_turns_a_tool_call_reply_into_a_proposal():
    call = {"function": {"name": "file_reader__read", "arguments": {"path": "a.md"}}}
    seen = []
    result = planner({"content": "", "tool_calls": [call]}, seen).next_step("task", TOOLS, [])
    assert result == ToolProposal("file_reader", "read", {"path": "a.md"})
    assert seen[0]["tools"][0]["function"]["name"] == "file_reader__read"
    assert seen[0]["stream"] is False


def test_text_without_a_tool_call_is_the_final_answer():
    assert planner({"content": "All done."}).next_step("t", TOOLS, []) == FinalAnswer("All done.")


def test_sends_earlier_results_back_to_the_model():
    seen = []
    done = Observation(
        ToolProposal("file_reader", "read", {"path": "a"}), "succeeded", {"x": 1}, None
    )
    planner({"content": "ok"}, seen).next_step("t", TOOLS, [done])
    assert [m["role"] for m in seen[0]["messages"]] == ["system", "user", "assistant", "tool"]
    assert json.loads(seen[0]["messages"][3]["content"])["output"] == {"x": 1}


def test_an_unusable_tool_name_is_an_error():
    call = {"function": {"name": "nonsense", "arguments": {}}}
    with pytest.raises(PlannerError):
        planner({"content": "", "tool_calls": [call]}).next_step("t", TOOLS, [])
