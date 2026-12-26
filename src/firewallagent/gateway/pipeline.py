"""Gathers everything known about a proposed call and turns it into a verdict."""

import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, replace

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from firewallagent.behaviour.anomaly import AnomalyDetector
from firewallagent.behaviour.events import CallEvent
from firewallagent.behaviour.rules import sequence_findings
from firewallagent.context.analyzer import task_mismatch
from firewallagent.db.models import ToolCall
from firewallagent.dlp.detector import ScanResult, redact, scan
from firewallagent.domain.decision import Classification, Decision, Trust
from firewallagent.domain.toolcall import NormalizedToolCall
from firewallagent.policy.engine import CallFacts, PolicySet, decide, trust_of
from firewallagent.policy.store import load_rules
from firewallagent.risk.engine import Signal, Thresholds, combine, policy_signal, score

RESOURCE_VALUES = {Classification.CONFIDENTIAL: 1.0, Classification.INTERNAL: 0.4}


@dataclass(frozen=True)
class Verdict:
    decision: Decision
    risk_score: int
    signals: list[Signal]


def load_history(
    db: Session, session_id: uuid.UUID, rules: PolicySet, without: uuid.UUID | None = None
) -> list[CallEvent]:
    query = select(ToolCall).where(ToolCall.session_id == session_id)
    if without is not None:  # a resumed call must not be judged by its own first attempt
        query = query.where(ToolCall.id != without)
    rows = db.scalars(query.order_by(ToolCall.received_at))
    return [_event(row, rules) for row in rows]


def _event(row: ToolCall, rules: PolicySet) -> CallEvent:
    values = {signal["name"]: signal["value"] for signal in row.signals or []}
    return CallEvent(
        tool=f"{row.tool_name}.{row.operation}",
        resource=row.resource or "unknown",
        destination=row.destination,
        trust=trust_of(row.destination, rules.trusted_domains),
        classification=Classification(row.classification or Classification.PUBLIC),
        status=row.status,
        mismatch=values.get("task_mismatch", 0.0),
        arguments_key=_key(row.arguments),
        argument_severity=values.get("sensitive_data", 0.0),
        output_severity=row.output_severity or 0.0,
    )


def _key(arguments: dict) -> str:
    return json.dumps(arguments, sort_keys=True)


class DecisionPipeline:
    def __init__(
        self, sessions: sessionmaker[Session], detector: AnomalyDetector, levels: Thresholds
    ) -> None:
        self._sessions = sessions
        self._detector = detector
        self._levels = levels

    def evaluate(self, call: NormalizedToolCall) -> Verdict:
        with self._sessions() as db:
            rules = load_rules(db)
            history = load_history(db, call.identity.session_id, rules, without=call.call_id)

        tool = f"{call.tool_name}.{call.operation}"
        allowed = call.identity.allowed_actions
        # The policy speaks first, and nothing after it can loosen its answer.
        policy = decide(
            CallFacts(call.identity.agent_role, tool, call.resource, call.destination, allowed),
            rules,
        )
        trust = trust_of(call.destination, rules.trusted_domains)
        mismatch, mismatch_message = task_mismatch(
            call.identity.task_description, allowed, tool, call.resource, call.destination
        )
        proposed = CallEvent(
            tool=tool,
            resource=call.resource,
            destination=call.destination,
            trust=trust,
            classification=policy.classification,
            status="proposed",
            mismatch=mismatch,
            # History holds redacted arguments, so compare like with like.
            arguments_key=_key(hide(call.arguments, call.destination, rules.identifiers)),
        )

        signals = [policy_signal(policy)]
        signals.append(Signal(name="task_mismatch", value=mismatch, message=mismatch_message))
        if call.destination is None:
            value = RESOURCE_VALUES.get(policy.classification, 0.0)
            message = f"The resource is {policy.classification}."
            signals.append(Signal(name="sensitive_resource", value=value, message=message))
        else:
            # The address itself is not scanned, only what would be sent to it.
            content = {k: v for k, v in call.arguments.items() if v != call.destination}
            found = scan(as_text(content), rules.identifiers)
            message = f"The outgoing data contains: {found.describe()}."
            signals.append(Signal(name="sensitive_data", value=found.severity, message=message))
            proposed = replace(proposed, argument_severity=found.severity)
            if trust is Trust.UNTRUSTED:
                message = "The destination is not on the trusted list."
                signals.append(Signal(name="untrusted_destination", value=1, message=message))
        signals += [
            Signal(name=f.name, value=f.severity, message=f.message)
            for f in sequence_findings(history, proposed)
        ]
        if self._detector.is_unusual([*history, proposed]):
            message = "The session does not look like normal work (machine learning)."
            signals.append(Signal(name="anomaly", value=1, message=message))

        signals = [signal for signal in signals if signal.value > 0]
        return Verdict(combine(policy, signals, self._levels, trust), score(signals), signals)

    def redact(self, arguments: dict, destination: str | None = None) -> dict:
        """The arguments as they may be stored."""
        with self._sessions() as db:
            identifiers = load_rules(db).identifiers
        return hide(arguments, destination, identifiers)

    def label_output(self, output: dict) -> ScanResult:
        """What kinds of sensitive data a tool returned. Remembered for the next calls."""
        with self._sessions() as db:
            identifiers = load_rules(db).identifiers
        return scan(as_text(output), identifiers)


def hide(arguments: dict, destination: str | None, identifiers: Sequence) -> dict:
    """Redact all values except the destination, which people need to see to judge a call."""
    hidden = redact(arguments, identifiers)
    if destination is not None:
        hidden |= {k: v for k, v in arguments.items() if v == destination}
    return hidden


def as_text(value: dict) -> str:
    """One text with names next to values, so that "salary": "51000" is recognisable."""
    parts = []
    for key, item in value.items():
        parts.append(f"{key}: {item}" if isinstance(item, str) else json.dumps({key: item}))
    return "\n".join(parts)
