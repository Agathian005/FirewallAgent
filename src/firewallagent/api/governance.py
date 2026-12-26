"""Endpoints for the people who watch over the agents: approvals, incidents, audit log."""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import Row, Select, select
from sqlalchemy.orm import Session, aliased

from firewallagent.api.dependencies import Approver, Db, Reviewer
from firewallagent.api.schemas import (
    ApprovalView,
    AuditEventView,
    CloseBody,
    DecisionBody,
    IncidentDetail,
    IncidentView,
    ProofView,
)
from firewallagent.api.views import audit_view, call_view, call_views, graph_view
from firewallagent.approval.service import ApprovalError, decide, expire_stale
from firewallagent.audit.log import Report, actor, record, verify
from firewallagent.audit.merkle import inclusion_proof, merkle_root
from firewallagent.audit.signer import Checkpoint
from firewallagent.db.models import (
    Agent,
    AgentSession,
    Approval,
    AuditEvent,
    Incident,
    Task,
    ToolCall,
    User,
)

router = APIRouter(prefix="/api/v1")
Requester = aliased(User)
Decider = aliased(User)
Limit = Annotated[int, Query(ge=1, le=500)]


# Approvals


def _approvals() -> Select[Any]:
    return (
        select(Approval, ToolCall, Task, Agent.name, Requester.name, Decider.name)
        .join(ToolCall, ToolCall.id == Approval.tool_call_id)
        .join(AgentSession, AgentSession.id == ToolCall.session_id)
        .join(Task, Task.id == AgentSession.task_id)
        .join(Agent, Agent.id == Task.agent_id)
        .join(Requester, Requester.id == Task.user_id)
        .outerjoin(Decider, Decider.id == Approval.decided_by)
        .order_by(Approval.requested_at.desc())
    )


def _approval_view(row: Row[Any]) -> ApprovalView:
    approval, call, task, agent_name, requester, decider = row
    return ApprovalView(
        call=call_view(call, task),
        state=approval.state,
        agent_name=agent_name,
        requested_by=requester,
        task_description=task.description,
        requested_at=approval.requested_at,
        expires_at=approval.expires_at,
        decided_by=decider,
        decided_at=approval.decided_at,
        reason=approval.reason,
    )


@router.get("/approvals", tags=["approvals"])
def list_approvals(
    reviewer: Reviewer,
    db: Db,
    state: Literal["pending", "approved", "used", "rejected", "expired", "any"] = "pending",
    limit: Limit = 100,
) -> list[ApprovalView]:
    """Newest first. Each one shows the action, the reasons and the risk signals."""
    expire_stale(db)
    db.commit()
    query = _approvals().limit(limit)
    if state != "any":
        query = query.where(Approval.state == state)
    return [_approval_view(row) for row in db.execute(query)]


@router.post("/approvals/{call_id}/decision", tags=["approvals"])
def decide_approval(
    call_id: uuid.UUID, body: DecisionBody, approver: Approver, db: Db
) -> ApprovalView:
    """Approve or reject. Final. The task's own user cannot do it, only another approver."""
    expire_stale(db)
    db.commit()
    try:
        decide(db, approver, call_id, body.approve, body.reason)
    except ApprovalError as error:
        raise HTTPException(error.status_code, error.message) from None
    db.commit()
    return _approval_view(db.execute(_approvals().where(Approval.tool_call_id == call_id)).one())


# Incidents


def _incidents() -> Select[Any]:
    return (
        select(Incident, Task.description, Agent.name, Requester.name, Decider.name)
        .join(AgentSession, AgentSession.id == Incident.session_id)
        .join(Task, Task.id == AgentSession.task_id)
        .join(Agent, Agent.id == Task.agent_id)
        .join(Requester, Requester.id == Task.user_id)
        .outerjoin(Decider, Decider.id == Incident.closed_by)
        .order_by(Incident.opened_at.desc())
    )


def _incident_fields(row: Row[Any]) -> dict[str, Any]:
    incident, description, agent_name, requester, closer = row
    return {
        "incident_id": incident.id,
        "session_id": incident.session_id,
        "state": "closed" if incident.closed_at else "open",
        "agent_name": agent_name,
        "requested_by": requester,
        "task_description": description,
        "opened_at": incident.opened_at,
        "blocked_calls": incident.blocked_calls,
        "highest_risk": incident.highest_risk,
        "closed_at": incident.closed_at,
        "closed_by": closer,
        "verdict": incident.verdict,
        "note": incident.note,
    }


def _one_incident(db: Session, incident_id: uuid.UUID) -> Row[Any]:
    row = db.execute(_incidents().where(Incident.id == incident_id)).one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such incident.")
    return row


@router.get("/incidents", tags=["incidents"])
def list_incidents(
    reviewer: Reviewer,
    db: Db,
    state: Literal["open", "closed"] | None = None,
    limit: Limit = 100,
) -> list[IncidentView]:
    query = _incidents().limit(limit)
    if state is not None:
        is_open = Incident.closed_at.is_(None)
        query = query.where(is_open if state == "open" else ~is_open)
    return [IncidentView(**_incident_fields(row)) for row in db.execute(query)]


@router.get("/incidents/{incident_id}", tags=["incidents"])
def get_incident(incident_id: uuid.UUID, reviewer: Reviewer, db: Db) -> IncidentDetail:
    """Everything needed to investigate: each call in order, the data-flow graph, the log."""
    fields = _incident_fields(_one_incident(db, incident_id))
    session_id = fields["session_id"]
    events = db.scalars(
        select(AuditEvent).where(AuditEvent.session_id == session_id).order_by(AuditEvent.seq)
    )
    return IncidentDetail(
        **fields,
        calls=call_views(db, AgentSession.id == session_id),
        graph=graph_view(db, session_id),
        audit_events=[audit_view(event) for event in events],
    )


@router.post("/incidents/{incident_id}/close", tags=["incidents"])
def close_incident(
    incident_id: uuid.UUID, body: CloseBody, reviewer: Reviewer, db: Db
) -> IncidentView:
    incident = db.scalar(select(Incident).where(Incident.id == incident_id).with_for_update())
    if incident is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such incident.")
    if incident.closed_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This incident is already closed.")
    incident.closed_at = datetime.now(UTC)
    incident.closed_by = reviewer.id
    incident.verdict = body.verdict
    incident.note = body.note
    data = {"incident_id": str(incident.id), "verdict": body.verdict, "note": body.note}
    record(db, "incident_closed", actor(reviewer), data, session_id=incident.session_id)
    db.commit()
    return IncidentView(**_incident_fields(_one_incident(db, incident_id)))


# Audit log


@router.get("/audit/events", tags=["audit"])
def list_audit_events(
    reviewer: Reviewer,
    db: Db,
    call_id: uuid.UUID | None = None,
    after: Annotated[int, Query(ge=0)] = 0,
    kind: Annotated[str | None, Query(max_length=40)] = None,
    newest: bool = False,
    limit: Limit = 100,
) -> list[AuditEventView]:
    """Oldest first, or newest first. To read on, pass the last seq you saw as "after"."""
    order = AuditEvent.seq.desc() if newest else AuditEvent.seq
    query = select(AuditEvent).where(AuditEvent.seq > after).order_by(order).limit(limit)
    if call_id is not None:
        query = query.where(AuditEvent.call_id == call_id)
    if kind is not None:
        query = query.where(AuditEvent.body.contains(f'"kind":"{kind}"', autoescape=True))
    return [audit_view(row) for row in db.scalars(query)]


@router.post("/audit/verify", tags=["audit"])
def verify_audit_log(
    reviewer: Reviewer, db: Db, request: Request, checkpoint: Checkpoint | None = None
) -> Report:
    """Check every entry. Send a checkpoint you saved earlier to also catch a rewritten log."""
    db.rollback()  # the login check began a transaction; this one needs a fixed view of the data
    db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
    return verify(db, request.app.state.signer, checkpoint)


@router.post("/audit/checkpoints", tags=["audit"])
def make_checkpoint(reviewer: Reviewer, db: Db, request: Request) -> Checkpoint:
    """A signed summary of the log so far. Keep it somewhere the database admin cannot reach."""
    hashes = _hashes(db)
    return request.app.state.signer.sign(size=len(hashes), root=merkle_root(hashes))


@router.get("/audit/events/{seq}/proof", tags=["audit"])
def prove_event(
    seq: int, size: Annotated[int, Query(ge=1)], reviewer: Reviewer, db: Db
) -> ProofView:
    """Shows that one entry is part of a checkpoint of this size, without the other entries."""
    hashes = _hashes(db)[:size]
    if not 1 <= seq <= len(hashes) or size != len(hashes):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "The log has no such entry or size.")
    return ProofView(
        seq=seq, size=size, hash=hashes[seq - 1], path=inclusion_proof(hashes, seq - 1)
    )


def _hashes(db: Session) -> list[str]:
    return list(db.scalars(select(AuditEvent.hash).order_by(AuditEvent.seq)))
