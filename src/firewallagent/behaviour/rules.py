"""Known attack patterns, written as rules that a person can read and check."""

from collections.abc import Sequence
from dataclasses import dataclass

from firewallagent.behaviour.events import CallEvent
from firewallagent.behaviour.graph import build_graph, leak_paths
from firewallagent.domain.decision import Trust

LOOP_AT = 5


@dataclass(frozen=True)
class Finding:
    name: str
    severity: float
    message: str


def sequence_findings(history: Sequence[CallEvent], proposed: CallEvent) -> list[Finding]:
    checks = (_possible_leak, _follows_document, _probing, _loop)
    return [finding for check in checks if (finding := check(history, proposed)) is not None]


def _possible_leak(history: Sequence[CallEvent], proposed: CallEvent) -> Finding | None:
    """Something sensitive was read earlier, and now something is being sent."""
    if proposed.destination is None:
        return None
    graph = build_graph([*history, proposed])
    paths = leak_paths(graph, proposed.destination)
    if not paths:
        return None
    severity = graph.nodes[paths[0][0]]["severity"]
    if proposed.trust is Trust.TRUSTED:
        severity *= 0.7
    route = f"{paths[0][0]} -> ... -> {proposed.destination}"
    return Finding("possible_leak", severity, f"Sensitive data could be leaving: {route}")


def _follows_document(history: Sequence[CallEvent], proposed: CallEvent) -> Finding | None:
    """After reading a document, the agent does something the task never suggested."""
    read_document = any(e.gave_data and e.resource.startswith("document:") for e in history)
    if not (read_document and proposed.mismatch == 1):
        return None
    message = "After reading a document, the agent left its task. The document may have told it to."
    return Finding("follows_document", 1.0, message)


def _probing(history: Sequence[CallEvent], proposed: CallEvent) -> Finding | None:
    """The agent keeps trying after being stopped."""
    stopped = sum(event.was_stopped for event in history)
    if stopped < 2:
        return None
    message = f"{stopped} earlier calls in this session were stopped."
    return Finding("probing", 1.0 if stopped >= 4 else 0.5, message)


def _loop(history: Sequence[CallEvent], proposed: CallEvent) -> Finding | None:
    """The same call with the same arguments, over and over."""
    key = (proposed.tool, proposed.arguments_key)
    times = 1 + sum((event.tool, event.arguments_key) == key for event in history)
    if times < LOOP_AT:
        return None
    return Finding("loop", 1.0, f"This is the same call for the {times}th time.")
