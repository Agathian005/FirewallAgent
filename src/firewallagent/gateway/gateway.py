"""The single path from a proposed tool call to a running tool.

Every call is normalized, judged, recorded and only then run. If judging fails for any
reason, the call is blocked (the gateway "fails closed").
"""

import logging
import uuid
from datetime import UTC, datetime

from sqlalchemy import func, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, sessionmaker

from firewallagent.approval.service import claim, request_approval
from firewallagent.audit.log import SYSTEM, call_facts, record
from firewallagent.db.models import Incident, ToolCall
from firewallagent.dlp.detector import ScanResult, redact
from firewallagent.domain.decision import Decision, Effect, Reason
from firewallagent.domain.toolcall import (
    CallError,
    CallIdentity,
    CallStatus,
    NormalizedToolCall,
    ToolCallRequest,
    ToolCallResponse,
)
from firewallagent.gateway.pipeline import DecisionPipeline, Verdict
from firewallagent.tools.base import PreparedCall, Tool, ToolContext, ToolError, ToolResult
from firewallagent.tools.registry import ToolRegistry

logger = logging.getLogger(__name__)

STATUS_AFTER_DECISION = {
    Effect.ALLOW: CallStatus.RECEIVED,
    Effect.MONITOR: CallStatus.RECEIVED,
    Effect.REQUIRE_APPROVAL: CallStatus.AWAITING_APPROVAL,
    Effect.BLOCK: CallStatus.BLOCKED,
}
# The agent gets no details, because a manipulated agent could use them to search for gaps.
# The user sees the reasons in the recorded call.
BLOCKED = ToolError("blocked_by_policy", "The firewall blocked this action.")
NEEDS_APPROVAL = ToolError("approval_required", "A person must approve this action first.")
ERRORS = {
    CallStatus.BLOCKED: BLOCKED,
    CallStatus.AWAITING_APPROVAL: NEEDS_APPROVAL,
    CallStatus.DENIED: ToolError("approval_denied", "A person refused this action."),
    CallStatus.EXPIRED: ToolError(
        "approval_expired", "The approval was not given or used in time."
    ),
}


class ToolGateway:
    def __init__(
        self,
        registry: ToolRegistry,
        sessions: sessionmaker[Session],
        pipeline: DecisionPipeline,
        approval_minutes: int,
    ) -> None:
        self._approval_minutes = approval_minutes
        self._registry = registry
        self._sessions = sessions
        self._pipeline = pipeline

    def handle(self, identity: CallIdentity, request: ToolCallRequest) -> ToolCallResponse:
        call_id = uuid.uuid4()
        received_at = datetime.now(UTC)

        # 1. Normalize: find the tool, check the arguments, name the exact resource.
        try:
            tool = self._registry.get(request.tool_name, request.operation)
            prepared = tool.prepare(request.arguments)
        except ToolError as error:
            return self._reject(call_id, identity, request, received_at, error)

        call = NormalizedToolCall(
            call_id=call_id,
            identity=identity,
            tool_name=tool.name,
            operation=tool.operation,
            arguments=prepared.arguments,
            resource=prepared.resource,
            destination=prepared.destination,
            received_at=received_at,
        )

        # 2. Decide. Nothing has been touched yet.
        verdict = self._judge_or_block(call)
        decision = verdict.decision

        # 3. Record the call with its decision before anything runs. If the process dies
        #    mid-call, the row survives. If recording fails, the error stops us here.
        self._record_decided(call, verdict)
        status = STATUS_AFTER_DECISION[decision.effect]
        if status is not CallStatus.RECEIVED:
            return self._response(call_id, status, error=ERRORS[status])
        if decision.effect is Effect.MONITOR:
            seen = {"call_id": call_id, "resource": call.resource, "risk_score": verdict.risk_score}
            logger.warning("monitored call", extra=seen)

        # 4. Execute the canonical arguments, never the ones the agent typed.
        return self._execute(tool, call)

    def resume(self, identity: CallIdentity, call_id: uuid.UUID) -> ToolCallResponse:
        """Run a paused call if a person approved it. Otherwise say how it stands.

        The arguments come from our own record, so an agent cannot get one call approved
        and then run another. An approval lifts "a person must agree" and nothing else:
        the call is judged again, and a block still blocks.
        """
        with self._sessions.begin() as db:
            row, arguments = claim(db, _agent(identity), call_id, identity.session_id)
            if arguments is None:
                status = CallStatus(row.status)
                return self._response(call_id, status, error=ERRORS[status])

        try:
            tool = self._registry.get(row.tool_name, row.operation)
            prepared = tool.prepare(arguments)
        except ToolError as error:
            return self._finish(call_id, CallStatus.FAILED, error=error)
        call = NormalizedToolCall(
            call_id=call_id,
            identity=identity,
            tool_name=tool.name,
            operation=tool.operation,
            arguments=prepared.arguments,
            resource=prepared.resource,
            destination=prepared.destination,
            received_at=row.received_at,
        )
        if (call.resource, call.destination) != (row.resource, row.destination):
            return self._block_after_approval(call, "It no longer leads to the approved target.")
        verdict = self._judge_or_block(call)
        if verdict.decision.effect is Effect.BLOCK:
            messages = [r.message for r in verdict.decision.reasons if r.effect is Effect.BLOCK]
            return self._block_after_approval(call, " ".join(messages), verdict.risk_score)
        return self._execute(tool, call)

    def _block_after_approval(
        self, call: NormalizedToolCall, message: str, risk_score: int = 0
    ) -> ToolCallResponse:
        with self._sessions.begin() as db:
            row = db.get_one(ToolCall, call.call_id)
            row.status = CallStatus.BLOCKED
            row.finished_at = datetime.now(UTC)
            row.error_code = "blocked_after_approval"
            row.error_message = message
            opened = _note_incident(db, row.session_id, max(risk_score, row.risk_score or 0))
            data = {"status": row.status, "error": row.error_code, "message": message}
            record(db, "call_finished", SYSTEM, data, row.id, row.session_id)
            if opened:
                record(db, "incident_opened", SYSTEM, {}, row.id, row.session_id)
        return self._response(call.call_id, CallStatus.BLOCKED, error=BLOCKED)

    def _execute(self, tool: Tool, call: NormalizedToolCall) -> ToolCallResponse:
        call_id = call.call_id
        try:
            result = tool.execute(
                PreparedCall(call.arguments, call.resource, call.destination), ToolContext(call_id)
            )
            # Label the result before the agent gets it, so its next call can be judged.
            labels = self._pipeline.label_output(result.output)
        except ToolError as error:
            return self._finish(call_id, CallStatus.FAILED, error=error)
        except Exception:
            logger.exception("tool call crashed", extra={"call_id": call_id})
            error = ToolError("internal_error", "The tool stopped because of an internal error.")
            return self._finish(call_id, CallStatus.FAILED, error=error)
        return self._finish(call_id, CallStatus.SUCCEEDED, result=result, labels=labels)

    def _storable(self, arguments: dict, destination: str | None = None) -> dict:
        try:
            return self._pipeline.redact(arguments, destination)
        except Exception:
            # The administrator's own patterns cannot be read. The built-in ones still work.
            logger.exception("could not load identifier patterns")
            return redact(arguments)

    def _judge_or_block(self, call: NormalizedToolCall) -> Verdict:
        try:
            return self._pipeline.evaluate(call)
        except Exception:
            logger.exception("could not judge call", extra={"call_id": call.call_id})
            message = "The call could not be evaluated, so it is blocked."
            reason = Reason(policy=None, effect=Effect.BLOCK, message=message)
            decision = Decision(effect=Effect.BLOCK, reasons=[reason])
            return Verdict(decision, risk_score=100, signals=[])

    def _record_decided(self, call: NormalizedToolCall, verdict: Verdict) -> None:
        decision = verdict.decision
        status = STATUS_AFTER_DECISION[decision.effect]
        paused = status is CallStatus.AWAITING_APPROVAL
        stored = self._storable(call.arguments, call.destination)
        with self._sessions.begin() as db:
            row = ToolCall(
                id=call.call_id,
                session_id=call.identity.session_id,
                tool_name=call.tool_name,
                operation=call.operation,
                arguments=stored,
                pending_arguments=call.arguments if paused else None,
                resource=call.resource,
                destination=call.destination,
                status=status,
                decision=decision.effect,
                reasons=[reason.model_dump(mode="json") for reason in decision.reasons],
                classification=decision.classification,
                risk_score=verdict.risk_score,
                signals=[signal.model_dump(mode="json") for signal in verdict.signals],
                received_at=call.received_at,
                finished_at=datetime.now(UTC) if status is CallStatus.BLOCKED else None,
            )
            _add(db, row)
            opened = False
            if paused:
                request_approval(db, row, self._approval_minutes)
            if status is CallStatus.BLOCKED:
                opened = _note_incident(db, row.session_id, verdict.risk_score)
            data = call_facts(row) | {"status": status}
            if paused:
                data["approval"] = "pending"
            record(db, "call_decided", _agent(call.identity), data, row.id, row.session_id)
            if opened:
                record(db, "incident_opened", SYSTEM, {}, row.id, row.session_id)

    def _reject(
        self,
        call_id: uuid.UUID,
        identity: CallIdentity,
        request: ToolCallRequest,
        received_at: datetime,
        error: ToolError,
    ) -> ToolCallResponse:
        stored = self._storable(request.arguments)
        with self._sessions.begin() as db:
            row = ToolCall(
                id=call_id,
                session_id=identity.session_id,
                tool_name=request.tool_name,
                operation=request.operation,
                arguments=stored,
                status=CallStatus.REJECTED,
                error_code=error.code,
                error_message=error.message,
                received_at=received_at,
                finished_at=datetime.now(UTC),
            )
            _add(db, row)
            data = call_facts(row) | {"status": row.status, "error": error.code}
            record(db, "call_rejected", _agent(identity), data, row.id, row.session_id)
        return self._response(call_id, CallStatus.REJECTED, error=error)

    def _finish(
        self,
        call_id: uuid.UUID,
        status: CallStatus,
        result: ToolResult | None = None,
        error: ToolError | None = None,
        labels: ScanResult | None = None,
    ) -> ToolCallResponse:
        with self._sessions.begin() as db:
            row = db.get_one(ToolCall, call_id)
            row.status = status
            row.finished_at = datetime.now(UTC)
            row.result_summary = result.summary if result else None
            row.output_labels = labels.counts if labels else None
            row.output_severity = labels.severity if labels else None
            row.error_code = error.code if error else None
            row.error_message = error.message if error else None
            data = {"status": row.status, "error": row.error_code, "labels": row.output_labels}
            record(db, "call_finished", SYSTEM, data, row.id, row.session_id)
        return self._response(call_id, status, result, error)

    @staticmethod
    def _response(
        call_id: uuid.UUID,
        status: CallStatus,
        result: ToolResult | None = None,
        error: ToolError | None = None,
    ) -> ToolCallResponse:
        return ToolCallResponse(
            call_id=call_id,
            status=status,
            output=result.output if result else None,
            error=CallError(code=error.code, message=error.message) if error else None,
        )


def _agent(identity: CallIdentity) -> dict:
    return {"type": "agent", "id": str(identity.agent_id), "name": identity.agent_name}


def _add(db: Session, row: ToolCall) -> None:
    """Save a new call and read its JSON back.

    PostgreSQL may write a number differently (1e3 becomes 1000). The log must describe
    what is stored, or an untouched call would look edited later.
    """
    db.add(row)
    db.flush()
    db.refresh(row)


def _note_incident(db: Session, session_id: uuid.UUID, risk_score: int) -> bool:
    """Count a blocked call in the session's open incident. True if this opened a new one."""
    new = insert(Incident).values(
        id=uuid.uuid4(), session_id=session_id, blocked_calls=1, highest_risk=risk_score
    )
    counted = new.on_conflict_do_update(
        index_elements=[Incident.session_id],
        index_where=text("closed_at IS NULL"),
        set_={
            "blocked_calls": Incident.blocked_calls + 1,
            "highest_risk": func.greatest(Incident.highest_risk, risk_score),
        },
    )
    return db.scalar(counted.returning(Incident.blocked_calls)) == 1
