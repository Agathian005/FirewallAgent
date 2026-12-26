"""The life of an approval request.

pending -> approved -> used        a person agreed, and the call was run (or re-checked)
pending -> rejected                a person refused
pending or approved -> expired     too late, or the agent has finished

Every change first locks the approval row, so two people, or a person and the agent,
cannot act on the same request at the same moment.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from firewallagent.audit.log import SYSTEM, actor, record
from firewallagent.db.models import AgentSession, Approval, Task, ToolCall, User
from firewallagent.domain.toolcall import CallStatus


class ApprovalError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def request_approval(db: Session, call: ToolCall, minutes: int) -> None:
    session = db.get_one(AgentSession, call.session_id)
    expires_at = min(datetime.now(UTC) + timedelta(minutes=minutes), session.expires_at)
    db.add(Approval(tool_call_id=call.id, state="pending", expires_at=expires_at))


def expire_stale(db: Session) -> None:
    """Close requests that nobody can use any more, and forget their full arguments."""
    rows = db.scalars(
        select(Approval)
        .join(ToolCall, ToolCall.id == Approval.tool_call_id)
        .join(AgentSession, AgentSession.id == ToolCall.session_id)
        .where(
            Approval.state.in_(["pending", "approved"]),
            or_(Approval.expires_at <= datetime.now(UTC), AgentSession.ended_at.is_not(None)),
        )
        .with_for_update(of=Approval, skip_locked=True)
    ).all()
    calls = []
    for approval in rows:
        call = db.get_one(ToolCall, approval.tool_call_id)
        approval.state = "expired"
        call.status = CallStatus.EXPIRED
        call.pending_arguments = None
        call.finished_at = datetime.now(UTC)
        calls.append(call)
    for call in calls:
        data = {"approval": "expired", "status": call.status}
        record(db, "approval_expired", SYSTEM, data, call.id, call.session_id)


def decide(db: Session, approver: User, call_id: uuid.UUID, approve: bool, reason: str) -> None:
    approval = db.scalar(select(Approval).where(Approval.tool_call_id == call_id).with_for_update())
    if approval is None:
        raise ApprovalError(404, "There is no such approval request.")
    if approval.state != "pending":
        raise ApprovalError(409, f"This request is already {approval.state}.")
    call = db.get_one(ToolCall, call_id)
    owner = db.scalar(
        select(Task.user_id).join(AgentSession).where(AgentSession.id == call.session_id)
    )
    if owner == approver.id:
        raise ApprovalError(403, "You cannot decide on your own task. Ask another approver.")
    approval.state = "approved" if approve else "rejected"
    approval.decided_by = approver.id
    approval.decided_at = datetime.now(UTC)
    approval.reason = reason
    call.status = CallStatus.APPROVED if approve else CallStatus.DENIED
    if not approve:
        call.pending_arguments = None
        call.finished_at = datetime.now(UTC)
    data = {"approval": approval.state, "status": call.status, "reason": reason}
    record(db, "approval_decided", actor(approver), data, call.id, call.session_id)


def claim(
    db: Session, who: dict[str, Any], call_id: uuid.UUID, session_id: uuid.UUID
) -> tuple[ToolCall, dict[str, Any] | None]:
    """Use up an approval. Returns the call, and its full arguments if it may run now."""
    approval = db.scalar(select(Approval).where(Approval.tool_call_id == call_id).with_for_update())
    call = db.get(ToolCall, call_id)
    if approval is None or call is None or call.session_id != session_id:
        raise ApprovalError(404, "There is no such paused call.")
    if approval.state == "used" and call.status != CallStatus.BLOCKED:
        raise ApprovalError(409, "This call has already been resumed.")
    if approval.state != "approved":
        return call, None
    arguments = call.pending_arguments
    approval.state = "used"
    call.status = CallStatus.RECEIVED
    call.pending_arguments = None
    data = {"approval": "used", "status": call.status}
    record(db, "call_resumed", who, data, call.id, call.session_id)
    return call, arguments
