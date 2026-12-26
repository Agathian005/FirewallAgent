"""Read-only endpoints for the dashboard, and the switch for an agent's role and access.

Every number is counted from the recorded calls when it is asked for.
"""

import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ColumnElement, Select, and_, case, func, or_, select
from sqlalchemy.orm import Session, aliased

from firewallagent.api.dependencies import CurrentAdmin, CurrentUser, Db, Reviewer
from firewallagent.api.schemas import AuditEventView, SessionGraph, ToolCallView
from firewallagent.api.views import audit_view, call_view, call_views, graph_view
from firewallagent.approval.service import expire_stale
from firewallagent.audit.log import actor, record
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
from firewallagent.domain.decision import Effect

router = APIRouter(prefix="/api/v1", tags=["dashboard"])
Requester = aliased(User)
Hours = Annotated[int, Query(ge=1, le=24 * 30)]
Limit = Annotated[int, Query(ge=1, le=200)]


class Threat(StrEnum):
    POLICY_VIOLATION = "policy_violation"
    DATA_LEAK = "data_leak"
    SUSPICIOUS_SEQUENCE = "suspicious_sequence"
    UNUSUAL_BEHAVIOUR = "unusual_behaviour"


# Which clues put a stopped call into which group. One call can be in several.
THREAT_SIGNALS: dict[Threat, list[dict[str, Any]]] = {
    Threat.POLICY_VIOLATION: [{"name": "policy", "value": 1}],
    Threat.DATA_LEAK: [{"name": "sensitive_data"}, {"name": "possible_leak"}],
    Threat.SUSPICIOUS_SEQUENCE: [
        {"name": "follows_document"},
        {"name": "probing"},
        {"name": "loop"},
        {"name": "possible_leak"},
    ],
    Threat.UNUSUAL_BEHAVIOUR: [{"name": "anomaly"}],
}


def _is_threat(threat: Threat) -> ColumnElement[bool]:
    stopped = ToolCall.decision.in_([Effect.BLOCK, Effect.REQUIRE_APPROVAL])
    return and_(stopped, or_(*(ToolCall.signals.contains([s]) for s in THREAT_SIGNALS[threat])))


class MeView(BaseModel):
    name: str
    is_admin: bool
    is_approver: bool


@router.get("/me")
def who_am_i(user: CurrentUser) -> MeView:
    return MeView(name=user.name, is_admin=user.is_admin, is_approver=user.is_approver)


class DecisionCounts(BaseModel):
    allow: int = 0
    monitor: int = 0
    require_approval: int = 0
    block: int = 0


class TimePoint(DecisionCounts):
    start: datetime


class RiskBin(BaseModel):
    from_score: int
    to_score: int
    calls: int


class Stats(BaseModel):
    since: datetime
    total_calls: int
    decisions: DecisionCounts
    rejected_calls: int  # malformed calls, which never reached a decision
    pending_approvals: int  # right now
    open_incidents: int  # right now
    levels: dict[str, int]
    timeline: list[TimePoint]
    bucket_minutes: int
    risk_histogram: list[RiskBin]
    threats: dict[Threat, int]
    signals: dict[str, int]


@router.get("/stats")
def statistics(reviewer: Reviewer, db: Db, request: Request, hours: Hours = 24) -> Stats:
    expire_stale(db)
    db.commit()
    minutes = _bucket_minutes(hours)
    width = timedelta(minutes=minutes)
    epoch = datetime(2020, 1, 1, tzinfo=UTC)
    now = datetime.now(UTC)
    # Whole buckets, so that the first bar is not shorter only because it was cut off.
    first = epoch + width * ((now - timedelta(hours=hours) - epoch) // width + 1)
    recent = ToolCall.received_at >= first

    bucket = func.date_bin(width, ToolCall.received_at, epoch)
    timeline = {}
    while first + width * len(timeline) <= now:
        start = first + width * len(timeline)
        timeline[start] = TimePoint(start=start)
    totals = DecisionCounts()
    judged = select(bucket, ToolCall.decision, func.count()).where(recent, ToolCall.decision != "")
    for start, decision, count in db.execute(judged.group_by(bucket, ToolCall.decision)):
        if start in timeline:  # a call can arrive while we are counting
            setattr(timeline[start], decision, count)
            setattr(totals, decision, getattr(totals, decision) + count)

    band = func.least(func.div(ToolCall.risk_score, 10), 9)
    bins = dict(
        db.execute(
            select(band, func.count())
            .where(recent, ToolCall.risk_score.is_not(None))
            .group_by(band)
        ).all()
    )
    threats = db.execute(
        select(*(func.count(case((_is_threat(t), 1))) for t in Threat)).where(recent)
    ).one()
    clue = func.jsonb_array_elements(ToolCall.signals).op("->>")("name").label("clue")
    clues = select(clue).where(recent).subquery()
    signals = db.execute(select(clues.c.clue, func.count()).group_by(clues.c.clue))
    settings = request.app.state.settings
    rejected = _count(db, select(ToolCall.id).where(recent, ToolCall.status == "rejected"))
    return Stats(
        since=first,
        total_calls=sum(totals.model_dump().values()) + rejected,
        decisions=totals,
        rejected_calls=rejected,
        pending_approvals=_count(db, select(Approval).where(Approval.state == "pending")),
        open_incidents=_count(db, select(Incident).where(Incident.closed_at.is_(None))),
        levels={
            "monitor": settings.risk_monitor_at,
            "approval": settings.risk_approval_at,
            "block": settings.risk_block_at,
        },
        timeline=list(timeline.values()),
        bucket_minutes=minutes,
        risk_histogram=[
            RiskBin(from_score=n * 10, to_score=100 if n == 9 else n * 10 + 9, calls=bins.get(n, 0))
            for n in range(10)
        ],
        threats=dict(zip(Threat, threats, strict=True)),
        signals=dict(signals.all()),
    )


def _count(db: Session, query: Select[Any]) -> int:
    return db.scalar(select(func.count()).select_from(query.subquery())) or 0


def _bucket_minutes(hours: int) -> int:
    """Pick a round bucket that gives between 7 and 30 bars."""
    for minutes in (5, 15, 30, 60, 180, 360, 1440):
        if hours * 60 / minutes <= 28:
            return minutes
    return 1440


class ActivityView(ToolCallView):
    agent_name: str
    requested_by: str
    task_description: str


@router.get("/activity")
def recent_activity(
    reviewer: Reviewer,
    db: Db,
    decision: Effect | None = None,
    threat: Threat | None = None,
    hours: Hours | None = None,
    limit: Limit = 50,
) -> list[ActivityView]:
    """Calls from every session, newest first."""
    query = (
        select(ToolCall, Task, Agent.name, Requester.name)
        .join(AgentSession, AgentSession.id == ToolCall.session_id)
        .join(Task, Task.id == AgentSession.task_id)
        .join(Agent, Agent.id == Task.agent_id)
        .join(Requester, Requester.id == Task.user_id)
        .order_by(ToolCall.received_at.desc())
        .limit(limit)
    )
    if decision is not None:
        query = query.where(ToolCall.decision == decision)
    if threat is not None:
        query = query.where(_is_threat(threat))
    if hours is not None:
        query = query.where(ToolCall.received_at >= datetime.now(UTC) - timedelta(hours=hours))
    return [
        ActivityView(
            **call_view(call, task).model_dump(),
            agent_name=agent,
            requested_by=user,
            task_description=task.description,
        )
        for call, task, agent, user in db.execute(query)
    ]


class SessionView(BaseModel):
    session_id: uuid.UUID
    task_id: uuid.UUID
    agent_name: str
    requested_by: str
    task_description: str
    state: str  # waiting (for a person), open, or ended
    started_at: datetime
    expires_at: datetime
    last_call_at: datetime | None
    calls: int
    stopped_calls: int
    highest_risk: int


class SessionDetail(BaseModel):
    session: SessionView
    calls: list[ToolCallView]
    graph: SessionGraph
    audit_events: list[AuditEventView]


def _sessions() -> Select[Any]:
    waiting = func.count(case((ToolCall.status == "awaiting_approval", 1)))
    is_open = and_(AgentSession.ended_at.is_(None), AgentSession.expires_at > func.now())
    stopped = ToolCall.status.in_(["blocked", "denied", "expired", "awaiting_approval"])
    last = func.max(ToolCall.received_at)
    return (
        select(
            AgentSession.id.label("session_id"),
            Task.id.label("task_id"),
            Agent.name.label("agent_name"),
            Requester.name.label("requested_by"),
            Task.description.label("task_description"),
            case((~is_open, "ended"), (waiting > 0, "waiting"), else_="open").label("state"),
            AgentSession.started_at,
            AgentSession.expires_at,
            last.label("last_call_at"),
            func.count(ToolCall.id).label("calls"),
            func.count(case((stopped, 1))).label("stopped_calls"),
            func.coalesce(func.max(ToolCall.risk_score), 0).label("highest_risk"),
        )
        .join(Task, Task.id == AgentSession.task_id)
        .join(Agent, Agent.id == Task.agent_id)
        .join(Requester, Requester.id == Task.user_id)
        .outerjoin(ToolCall, ToolCall.session_id == AgentSession.id)
        .group_by(AgentSession.id, Task.id, Agent.name, Requester.name)
        .order_by(func.coalesce(last, AgentSession.started_at).desc())
    )


@router.get("/sessions")
def list_sessions(reviewer: Reviewer, db: Db, limit: Limit = 20) -> list[SessionView]:
    rows = db.execute(_sessions().limit(limit)).mappings()
    return [SessionView(**row) for row in rows]


@router.get("/sessions/{session_id}/details")
def session_details(session_id: uuid.UUID, reviewer: Reviewer, db: Db) -> SessionDetail:
    row = db.execute(_sessions().where(AgentSession.id == session_id)).mappings().one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such session.")
    events = select(AuditEvent).where(AuditEvent.session_id == session_id)
    return SessionDetail(
        session=SessionView(**row),
        calls=call_views(db, AgentSession.id == session_id),
        graph=graph_view(db, session_id),
        audit_events=[audit_view(e) for e in db.scalars(events.order_by(AuditEvent.seq))],
    )


class RuleOptions(BaseModel):
    tools: list[str]
    roles: list[str]


@router.get("/rule-options")
def rule_options(reviewer: Reviewer, db: Db, request: Request) -> RuleOptions:
    """What a policy form can offer: the tools that exist and the roles in use."""
    roles = db.scalars(select(Agent.role).distinct().order_by(Agent.role))
    return RuleOptions(tools=sorted(request.app.state.registry.names()), roles=list(roles))


class AgentView(BaseModel):
    id: uuid.UUID
    name: str
    role: str
    is_active: bool
    access_until: datetime


class AgentChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]{0,63}$")
    is_active: bool | None = None


def _agent_view(agent: Agent) -> AgentView:
    return AgentView(
        id=agent.id,
        name=agent.name,
        role=agent.role,
        is_active=agent.is_active,
        access_until=agent.key_expires_at,
    )


@router.get("/agents")
def list_agents(reviewer: Reviewer, db: Db) -> list[AgentView]:
    return [_agent_view(agent) for agent in db.scalars(select(Agent).order_by(Agent.name))]


@router.patch("/agents/{agent_id}")
def change_agent(agent_id: uuid.UUID, body: AgentChange, admin: CurrentAdmin, db: Db) -> AgentView:
    """A new role changes which policies apply. An inactive agent is refused everywhere."""
    agent = db.scalar(select(Agent).where(Agent.id == agent_id).with_for_update())
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such agent.")
    before = {"name": agent.name, "role": agent.role, "is_active": agent.is_active}
    for field, value in body.model_dump(exclude_none=True).items():
        setattr(agent, field, value)
    after = {"name": agent.name, "role": agent.role, "is_active": agent.is_active}
    if after != before:
        record(db, "agent_changed", actor(admin), {"before": before, "after": after})
        db.commit()
    return _agent_view(agent)
