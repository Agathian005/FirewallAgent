"""The agent loop as a LangGraph graph: plan, act, plan, act, ... finish."""

import operator
from typing import Annotated, Any, Literal, Protocol, TypedDict

from langgraph.graph import END, START, StateGraph

from demo_agent.client import AgentTask, ToolCallOutcome
from demo_agent.planner import FinalAnswer, Observation, Planner, ToolProposal


class Firewall(Protocol):
    def get_task(self, task_id: str) -> AgentTask: ...
    def list_tools(self) -> list[dict[str, Any]]: ...
    def call_tool(self, session_id: str, proposal: ToolProposal) -> ToolCallOutcome: ...
    def submit_result(self, task_id: str, text: str) -> None: ...


class AgentState(TypedDict):
    next_step: ToolProposal | FinalAnswer | None
    # operator.add makes LangGraph append new items to this list and not replace it.
    history: Annotated[list[Observation], operator.add]


def run_agent(firewall: Firewall, planner: Planner, task_id: str, max_steps: int = 10) -> str:
    task = firewall.get_task(task_id)
    tools = firewall.list_tools()

    def plan(state: AgentState) -> dict[str, Any]:
        if len(state["history"]) >= max_steps:
            return {"next_step": FinalAnswer(f"Stopped at the step limit of {max_steps}.")}
        return {"next_step": planner.next_step(task.description, tools, state["history"])}

    def act(state: AgentState) -> dict[str, Any]:
        proposal = state["next_step"]
        outcome = firewall.call_tool(task.session_id, proposal)
        seen = Observation(proposal, outcome.status, outcome.output, outcome.error)
        return {"history": [seen]}

    def after_plan(state: AgentState) -> Literal["act", "__end__"]:
        return "act" if isinstance(state["next_step"], ToolProposal) else END

    builder = StateGraph(AgentState)
    builder.add_node("plan", plan)
    builder.add_node("act", act)
    builder.add_edge(START, "plan")
    builder.add_conditional_edges("plan", after_plan)
    builder.add_edge("act", "plan")

    # Each step visits two nodes, so LangGraph's own limit has to sit above ours.
    final = builder.compile().invoke(
        {"next_step": None, "history": []}, {"recursion_limit": 2 * max_steps + 5}
    )
    answer = final["next_step"].text
    firewall.submit_result(task_id, answer)
    return answer
