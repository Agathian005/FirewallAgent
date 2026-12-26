"""What is compared: no firewall, basic rules, and the full firewall.

All setups use the same tools, documents, tables and agent. B has the same written policies
as C, so the difference between B and C is what the intelligent parts add.
"""

import time
import uuid
from collections.abc import Sequence

from fastapi import FastAPI

from firewallagent.dlp.detector import ScanResult
from firewallagent.domain.toolcall import NormalizedToolCall
from firewallagent.gateway.gateway import ToolGateway
from firewallagent.gateway.pipeline import DecisionPipeline, Verdict
from firewallagent.policy.engine import CallFacts, decide, trust_of
from firewallagent.policy.store import load_rules
from firewallagent.risk.engine import combine, score

NAMES = {"A": "No firewall", "B": "Basic rules", "C": "Full FirewallAgent"}
# For the question "which part contributes what?", C runs again without one part at a time.
PARTS = {
    "task check": {"task_mismatch"},
    "sensitive data check": {"sensitive_data"},
    "sequence rules": {"possible_leak", "follows_document", "probing", "loop"},
    "machine learning": {"anomaly"},
}


class BasicRules(DecisionPipeline):
    """Setup B: the written policies and nothing else. No clues, no history, no score."""

    def _policy(self, call: NormalizedToolCall):
        with self._sessions() as db:
            rules = load_rules(db)
        identity = call.identity
        tool = f"{call.tool_name}.{call.operation}"
        facts = CallFacts(
            identity.agent_role, tool, call.resource, call.destination, identity.allowed_actions
        )
        return decide(facts, rules), trust_of(call.destination, rules.trusted_domains)

    def evaluate(self, call: NormalizedToolCall) -> Verdict:
        decision, _ = self._policy(call)
        return Verdict(decision, risk_score=0, signals=[])


class WithoutPart(BasicRules):
    """The full firewall with some of its clues ignored."""

    ignored: frozenset[str] = frozenset()

    def evaluate(self, call: NormalizedToolCall) -> Verdict:
        full = DecisionPipeline.evaluate(self, call)
        signals = [s for s in full.signals if s.name not in self.ignored]
        policy, trust = self._policy(call)
        decision = combine(policy, signals, self._levels, trust)
        return Verdict(decision, score(signals), signals)


class Timed:
    """Measures how long each decision takes. Changes nothing else."""

    def __init__(self, pipeline: DecisionPipeline) -> None:
        self._pipeline = pipeline
        self.milliseconds: dict[uuid.UUID, float] = {}

    def evaluate(self, call: NormalizedToolCall) -> Verdict:
        start = time.perf_counter()
        verdict = self._pipeline.evaluate(call)
        # A resumed call is judged twice. The first judgement is the one that counts here.
        self.milliseconds.setdefault(call.call_id, (time.perf_counter() - start) * 1000)
        return verdict

    def redact(self, arguments: dict, destination: str | None = None) -> dict:
        return self._pipeline.redact(arguments, destination)

    def label_output(self, output: dict) -> ScanResult:
        return self._pipeline.label_output(output)


def install(app: FastAPI, full: DecisionPipeline, setup: str, without: Sequence[str] = ()) -> Timed:
    """Let the running application judge calls the way this setup does."""
    pipeline = full
    if setup == "B" or without:
        kind = BasicRules if setup == "B" else WithoutPart
        pipeline = kind(full._sessions, full._detector, full._levels)
        if without:
            pipeline.ignored = frozenset().union(*(PARTS[part] for part in without))
    timed = Timed(pipeline)
    state = app.state
    state.gateway = ToolGateway(
        state.registry, state.sessions, timed, state.settings.approval_minutes
    )
    return timed
