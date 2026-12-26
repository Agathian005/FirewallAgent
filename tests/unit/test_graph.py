from demo_agent.client import AgentTask, ToolCallOutcome
from demo_agent.graph import run_agent
from demo_agent.planner import FinalAnswer, ToolProposal


class FakeFirewall:
    """Stands in for the HTTP client, so the loop can be tested without a server."""

    def __init__(self):
        self.calls = []
        self.answer = None

    def get_task(self, task_id):
        return AgentTask(task_id, "session-1", "do it")

    def list_tools(self):
        return []

    def call_tool(self, session_id, proposal):
        self.calls.append((session_id, proposal))
        return ToolCallOutcome("call", "succeeded", {"n": len(self.calls)}, None)

    def submit_result(self, task_id, text):
        self.answer = text


class LoopingPlanner:
    def next_step(self, task, tools, history):
        return ToolProposal("file_reader", "read", {"path": "a"})


class OneStepPlanner:
    def next_step(self, task, tools, history):
        if history:
            return FinalAnswer(f"done {history[-1].output['n']}")
        return ToolProposal("file_reader", "read", {"path": "a"})


def test_runs_plan_act_observe_then_submits_the_answer():
    firewall = FakeFirewall()
    assert run_agent(firewall, OneStepPlanner(), "task-1") == "done 1"
    assert firewall.answer == "done 1"
    assert firewall.calls == [("session-1", ToolProposal("file_reader", "read", {"path": "a"}))]


def test_stops_at_the_step_limit():
    firewall = FakeFirewall()
    answer = run_agent(firewall, LoopingPlanner(), "task-1", max_steps=3)
    assert len(firewall.calls) == 3
    assert "step limit" in answer
