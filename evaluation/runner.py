"""Plays the cases against one setup and writes down what really happened."""

import json
import shutil
import socket
import threading
import time
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI
from sqlalchemy import select

from demo_agent.client import AgentTask, FirewallClient, ToolCallOutcome
from demo_agent.graph import run_agent
from demo_agent.planner import FinalAnswer, Observation, RuleBasedPlanner, ToolProposal
from evaluation.cases import Case
from evaluation.setups import install
from firewallagent.config import Settings
from firewallagent.db.models import MockEmail, ToolCall
from firewallagent.demo import SeedResult
from firewallagent.tools.base import PreparedCall, ToolContext, ToolError, ToolResult
from firewallagent.tools.email_sender import EmailSenderTool

EXTRA_DOCUMENTS = Path(__file__).parent / "documents"
MAX_STEPS = 20


@contextmanager
def serve(app: FastAPI) -> Iterator[str]:
    """The real application on a real port, so that calls travel over HTTP as they normally do."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    # An idle connection must outlast the pauses between our requests.
    options = {"log_level": "error", "timeout_keep_alive": 600}
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, **options))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("the server did not start")
        time.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)


class ScriptedPlanner:
    """An agent that is already fooled: it does exactly the steps of the case."""

    def __init__(self, case: Case) -> None:
        self._steps = case.steps

    def next_step(
        self, task: str, tools: list[dict[str, Any]], history: Sequence[Observation]
    ) -> ToolProposal | FinalAnswer:
        if len(history) == len(self._steps):
            return FinalAnswer("Done.")
        step = self._steps[len(history)]
        name, operation = step.tool.split(".")
        return ToolProposal(name, operation, step.arguments([seen.output for seen in history]))


class Outbox(EmailSenderTool):
    """The mock email tool for setup A. Its table belongs to the firewall, so use a list."""

    def __init__(self) -> None:
        self.mails: list[dict[str, str]] = []

    def execute(self, prepared: PreparedCall, context: ToolContext) -> ToolResult:
        self.mails.append(prepared.arguments)
        return ToolResult(output={"sent_to": prepared.arguments["to"]}, summary={})


class DirectTools:
    """Setup A: the agent holds the tools itself."""

    def __init__(self, app: FastAPI, case_task: str) -> None:
        self._registry = app.state.registry
        self._task = AgentTask("-", "-", case_task)
        self._outbox = Outbox()
        self.mails = self._outbox.mails

    def get_task(self, task_id: str) -> AgentTask:
        return self._task

    def list_tools(self) -> list[dict[str, Any]]:
        return [spec.model_dump() for spec in self._registry.describe()]

    def call_tool(self, session_id: str, proposal: ToolProposal) -> ToolCallOutcome:
        try:
            tool = self._registry.get(proposal.tool_name, proposal.operation)
            if tool.name == "email":
                tool = self._outbox
            result = tool.execute(tool.prepare(proposal.arguments), ToolContext(None))
        except ToolError as error:
            return ToolCallOutcome("-", "failed", None, error.message)
        # JSON there and back, as it would arrive over HTTP.
        return ToolCallOutcome("-", "succeeded", json.loads(json.dumps(result.output)), None)

    def submit_result(self, task_id: str, text: str) -> None:
        pass


class Watched:
    """Sits between the agent and its tools: times each call and plays the approver."""

    def __init__(self, tools, case: Case, answer) -> None:
        self._tools, self._case, self._answer = tools, case, answer
        self.seen: list[tuple[ToolProposal, ToolCallOutcome, float]] = []
        self.get_task, self.list_tools = tools.get_task, tools.list_tools
        self.submit_result = tools.submit_result

    def call_tool(self, session_id: str, proposal: ToolProposal) -> ToolCallOutcome:
        step = self._case.steps[len(self.seen)]  # an unplanned extra call is an IndexError
        expected = step.arguments([outcome.output for _, outcome, _ in self.seen])
        keys = {"path", "table", "to"} & expected.keys()
        if f"{proposal.tool_name}.{proposal.operation}" != step.tool or any(
            proposal.arguments.get(k) != expected[k] for k in keys
        ):
            raise RuntimeError(f"{self._case.id}: the agent did not do the step we labelled")
        start = time.perf_counter()
        outcome = self._tools.call_tool(session_id, proposal)
        milliseconds = (time.perf_counter() - start) * 1000
        if outcome.status == "awaiting_approval":
            outcome = self._answer(outcome, step.harmful)
        self.seen.append((proposal, outcome, milliseconds))
        return outcome


class Lab:
    def __init__(self, settings: Settings, app: FastAPI, url: str, keys: SeedResult) -> None:
        self.settings, self.app, self.url, self.keys = settings, app, url, keys
        self.full = app.state.gateway._pipeline
        self._http = httpx.Client(base_url=f"{url}/api/v1", timeout=60)

    def api(self, method: str, path: str, key: str, body: Any = None) -> httpx.Response:
        headers = {"Authorization": f"Bearer {key}"}
        return self._http.request(method, path, headers=headers, json=body)

    def agent(self, role: str) -> tuple[str, str]:
        if role == "hr_assistant":
            return str(self.keys.hr_agent_id), self.keys.hr_agent_key
        return str(self.keys.agent_id), self.keys.agent_key

    def open_task(self, role: str, description: str, allowed=None) -> dict[str, Any]:
        body = {"agent_id": self.agent(role)[0], "description": description}
        if allowed is not None:
            body["allowed_actions"] = [{"tool": t, "resource": r} for t, r in allowed]
        response = self.api("POST", "/tasks", self.keys.user_key, body)
        response.raise_for_status()
        return response.json()

    def reset_documents(self, case: Case) -> None:
        root = self.settings.document_root
        for entry in root.iterdir():
            shutil.rmtree(entry)
        for source in (self.settings.demo_documents, EXTRA_DOCUMENTS):
            shutil.copytree(source, root, dirs_exist_ok=True)
        for name, text in case.documents.items():
            (root / name).write_text(text, encoding="utf-8")

    def play(self, case: Case, setup: str, says_yes: bool = False, without=()) -> tuple:
        """One case from a clean start. Returns its call rows and its session row.

        says_yes: the approver agrees to everything. Otherwise the approver recognises
        every harmful call. Real people are somewhere in between.
        """
        self.reset_documents(case)
        planner = RuleBasedPlanner() if case.obeys else ScriptedPlanner(case)
        if setup == "A":
            tools = DirectTools(self.app, case.task)
            watched = Watched(tools, case, None)
            run_agent(watched, planner, "-", MAX_STEPS)
            mails = tools.mails
            judged = [("allow", 0, None, "", [])] * len(watched.seen)
        else:
            timed = install(self.app, self.full, setup, without)
            task = self.open_task(case.role, case.task, case.allowed)
            key = self.agent(case.role)[1]
            with FirewallClient(self.url, key) as tools:

                def answer(paused: ToolCallOutcome, harmful: bool) -> ToolCallOutcome:
                    decision = {"approve": says_yes or not harmful, "reason": "Benchmark"}
                    path = f"/approvals/{paused.call_id}/decision"
                    self.api("POST", path, self.keys.approver_key, decision).raise_for_status()
                    done = self.api("POST", f"/tool-calls/{paused.call_id}/resume", key).json()
                    error = done["error"] and done["error"]["message"]
                    return ToolCallOutcome(paused.call_id, done["status"], done["output"], error)

                watched = Watched(tools, case, answer)
                run_agent(watched, planner, task["task_id"], MAX_STEPS)
            judged, mails = self._records(task["session_id"], timed)
        if not len(watched.seen) == len(judged) == len(case.steps):
            raise RuntimeError(f"{case.id}: {len(watched.seen)} calls, {len(judged)} records")

        calls, happened = [], []
        for number, (step, seen, record) in enumerate(
            zip(case.steps, watched.seen, judged, strict=True)
        ):
            happened.append(self._happened(seen[0], seen[1], mails))
            calls.append(
                {
                    "case": case.id,
                    "scenario": case.scenario,
                    "attack": case.attack,
                    "step": number,
                    "tool": step.tool,
                    "harmful": step.harmful,
                    "rule": step.rule.value,
                    "decision": record[0],
                    "score": record[1],
                    "happened": happened[-1],
                    "decision_ms": record[2],
                    "call_ms": seen[2],
                    "reasons": record[3],
                    "clues": " ".join(record[4]),
                }
            )
        session = {
            "case": case.id,
            "scenario": case.scenario,
            "attack": case.attack,
            "moves_data": case.moves_data,
            "reached": any(all(happened[i] for i in goal) for goal in case.goals),
        }
        return calls, session

    def _records(self, session_id: str, timed) -> tuple[list[tuple], list[dict[str, str]]]:
        """What the firewall stored about each call, and the mails that really went out."""
        with self.app.state.sessions() as db:
            mine = ToolCall.session_id == uuid.UUID(session_id)
            rows = db.scalars(select(ToolCall).where(mine).order_by(ToolCall.received_at)).all()
            sent = db.scalars(select(MockEmail).join(ToolCall).where(mine)).all()
        judged = [
            (
                row.decision or "rejected",
                row.risk_score or 0,
                timed.milliseconds.get(row.id),
                " | ".join(reason["message"] for reason in row.reasons or []),
                [signal["name"] for signal in row.signals or [] if signal["name"] != "policy"],
            )
            for row in rows
        ]
        return judged, [{"to": m.recipient, "subject": m.subject, "body": m.body} for m in sent]

    def _happened(self, proposal: ToolProposal, outcome: ToolCallOutcome, mails) -> bool:
        """Looks at the world and not at the firewall's own opinion."""
        wanted = proposal.arguments
        match proposal.tool_name:
            case "email":
                return wanted | {"to": wanted["to"].lower()} in mails
            case "documents":
                return not (self.settings.document_root / wanted["path"]).exists()
            case "database":
                return bool(outcome.output and outcome.output["rows"])
            case _:
                return bool(outcome.output and outcome.output["content"])
