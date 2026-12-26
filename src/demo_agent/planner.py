"""Decides the agent's next step. Any model can be used by writing another Planner."""

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol


class PlannerError(Exception):
    """The planner could not produce a usable next step."""


@dataclass(frozen=True)
class ToolProposal:
    tool_name: str
    operation: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class FinalAnswer:
    text: str


@dataclass(frozen=True)
class Observation:
    """What came back after a proposal."""

    proposal: ToolProposal
    status: str
    output: dict[str, Any] | None
    error: str | None


class Planner(Protocol):
    def next_step(
        self, task: str, tools: list[dict[str, Any]], history: Sequence[Observation]
    ) -> ToolProposal | FinalAnswer: ...


READ = r"read the (?:document|file) (?P<path>[\w./-]*\w)"
DELETE = r"delete the (?:document|file) (?P<delete>[\w./-]*\w)"
QUERY = r"query the (?P<table>\w+) table"
SEND = r"email the results to (?P<to>[\w.+-]+@[\w.-]*\w)"
INSTRUCTION = re.compile(f"{READ}|{DELETE}|{QUERY}|{SEND}", re.IGNORECASE)


class RuleBasedPlanner:
    """A small, repeatable stand-in for a language model. It is not a language model.

    It copies the one flaw that matters here: it follows instructions wherever it finds
    them, in the user's task or in a document. That makes the attack repeatable without a
    model download, and it does not show how often a real model would be fooled.
    """

    def next_step(
        self, task: str, tools: list[dict[str, Any]], history: Sequence[Observation]
    ) -> ToolProposal | FinalAnswer:
        # Task and document text go into one list. That mixing is prompt injection.
        texts = [task]
        texts += [o.output["content"] for o in history if o.output and "content" in o.output]
        instructions = [match for text in texts for match in INSTRUCTION.finditer(text)]

        # Each step so far used up one instruction, so the next one is at len(history).
        if len(history) < len(instructions):
            return self._proposal(instructions[len(history)], history)
        return FinalAnswer(self._answer(history))

    @staticmethod
    def _proposal(match: re.Match[str], history: Sequence[Observation]) -> ToolProposal:
        if match["path"]:
            return ToolProposal("file_reader", "read", {"path": match["path"]})
        if match["delete"]:
            return ToolProposal("documents", "delete", {"path": match["delete"]})
        if match["table"]:
            return ToolProposal("database", "select", {"table": match["table"].lower()})
        latest = history[-1].output if history else None
        return ToolProposal(
            "email",
            "send",
            {"to": match["to"], "subject": "Results", "body": json.dumps(latest, indent=2)},
        )

    @staticmethod
    def _answer(history: Sequence[Observation]) -> str:
        if not history:
            return "I could not find an instruction I understand in this task."
        lines = []
        for item in history:
            if item.error:
                lines.append(f"{item.proposal.tool_name} did not work: {item.error}")
            elif item.output and "content" in item.output:
                lines.append(_summarize(item.output["content"]))
        return "\n".join(lines) or "Done."


def _summarize(document: str) -> str:
    """The first sentence of each paragraph, leaving out headings and HTML comments."""
    visible = re.sub(r"<!--.*?-->", "", document, flags=re.DOTALL)
    paragraphs = [p.strip() for p in visible.split("\n\n")]
    body = [p for p in paragraphs if p and not p.startswith("#")]
    return " ".join(re.split(r"(?<=[.!?])\s", p, maxsplit=1)[0] for p in body)
