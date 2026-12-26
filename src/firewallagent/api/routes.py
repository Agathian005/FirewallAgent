"""The HTTP API. Routes check who is asking, then hand over to the gateway or the database."""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.orm import Session

from firewallagent.api.dependencies import CurrentAgent, CurrentUser, Db, Principal
from firewallagent.api.schemas import (
    SessionGraph,
    TaskCreate,
    TaskResult,
    TaskView,
    ToolCallView,
)
from firewallagent.api.views import call_views, graph_view
from firewallagent.approval.service import ApprovalError, expire_stale
from firewallagent.config import Settings
from firewallagent.db.models import Agent, AgentSession, Task, ToolCall
from firewallagent.domain.toolcall import CallIdentity, ToolCallRequest, ToolCallResponse
from firewallagent.tools.registry import ToolSpec

health = APIRouter(tags=["health"])
router = APIRouter(prefix="/api/v1")


@health.get("/healthz")
def healthz(db: Db) -> dict[str, str]:
    db.execute(text("SELECT 1"))
    return {"status": "ok"}


def _view(session: AgentSession) -> TaskView:
    task = session.task
    return TaskView(
        task_id=task.id,
        session_id=session.id,
        user_id=task.user_id,
        agent_id=task.agent_id,
        description=task.description,
        allowed_actions=task.allowed_actions,
        result=task.result,
        is_open=session.ended_at is None and session.expires_at > datetime.now(UTC),
        expires_at=session.expires_at,
    )


@router.post("/tasks", status_code=status.HTTP_201_CREATED, tags=["tasks"])
def create_task(body: TaskCreate, user: CurrentUser, db: Db, request: Request) -> TaskView:
    """A user gives an agent a task. This also opens the session the agent will work in."""
    if db.get(Agent, body.agent_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such agent.")
    actions = body.allowed_actions
    unknown = {a.tool for a in actions or ()} - request.app.state.registry.names()
    if unknown:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"There is no such tool: {sorted(unknown)}"
        )
    task = Task(
        user_id=user.id,
        agent_id=body.agent_id,
        description=body.description,
        allowed_actions=None if actions is None else [a.model_dump() for a in actions],
    )
    lifetime = timedelta(minutes=request.app.state.settings.session_minutes)
    session = AgentSession(task=task, expires_at=datetime.now(UTC) + lifetime)
    db.add(session)
    db.commit()
    return _view(session)


@router.get("/tasks/{task_id}", tags=["tasks"])
def get_task(task_id: uuid.UUID, principal: Principal, db: Db) -> TaskView:
    """Only the task's owner and its assigned agent can see it."""
    session = db.scalar(
        select(AgentSession)
        .join(Task)
        .where(Task.id == task_id, or_(Task.user_id == principal.id, Task.agent_id == principal.id))
    )
    if session is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such task.")
    return _view(session)


@router.post("/tasks/{task_id}/result", tags=["tasks"])
def submit_result(task_id: uuid.UUID, body: TaskResult, agent: CurrentAgent, db: Db) -> TaskView:
    """The agent hands in its answer. The session closes, so no more tool calls are accepted."""
    session = db.scalar(
        select(AgentSession)
        .join(Task)
        .where(Task.id == task_id, Task.agent_id == agent.id)
        .with_for_update()
    )
    if session is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such task.")
    if session.ended_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This task already has a result.")
    session.task.result = body.result
    session.ended_at = datetime.now(UTC)
    db.flush()
    expire_stale(db)  # nobody is left to use an approval
    db.commit()
    return _view(session)


@router.get("/tools", tags=["tool calls"])
def list_tools(agent: CurrentAgent, request: Request) -> list[ToolSpec]:
    return request.app.state.registry.describe()


def _reserve_call(
    db: Session, session_id: uuid.UUID, agent: Agent, settings: Settings
) -> AgentSession:
    """Check the session and count this call against its limit, in one database statement.

    Checking first and counting afterwards would let calls that arrive together slip past
    the limit. PostgreSQL runs UPDATEs of one row one after another, so this cannot happen.
    """
    owned = AgentSession.task_id.in_(select(Task.id).where(Task.agent_id == agent.id))
    reserved = db.scalar(
        update(AgentSession)
        .where(
            AgentSession.id == session_id,
            owned,
            AgentSession.ended_at.is_(None),
            AgentSession.expires_at > func.now(),
            AgentSession.call_count < settings.max_calls_per_session,
        )
        .values(call_count=AgentSession.call_count + 1)
        .returning(AgentSession.id)
    )
    db.commit()
    session = db.scalar(select(AgentSession).where(AgentSession.id == session_id, owned))
    if session is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such session.")
    if reserved is not None:
        return session
    if session.ended_at is not None or session.expires_at <= datetime.now(UTC):
        raise HTTPException(status.HTTP_409_CONFLICT, "This session is closed or has expired.")
    raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "This session has used all its calls.")


@router.post("/tool-calls", tags=["tool calls"])
def call_tool(
    body: ToolCallRequest, agent: CurrentAgent, db: Db, request: Request
) -> ToolCallResponse:
    """The only way to run a tool.

    A well-formed request gets status 200 and says in the body what happened to the call.
    """
    session = _reserve_call(db, body.session_id, agent, request.app.state.settings)
    identity = _identity(agent, session)
    db.close()  # give the connection back before the tool runs
    return request.app.state.gateway.handle(identity, body)


@router.post("/tool-calls/{call_id}/resume", tags=["tool calls"])
def resume_call(
    call_id: uuid.UUID, agent: CurrentAgent, db: Db, request: Request
) -> ToolCallResponse:
    """The agent asks about its paused call. If it was approved, it runs now, once."""
    session = db.scalar(
        select(AgentSession)
        .join(Task)
        .join(ToolCall, ToolCall.session_id == AgentSession.id)
        .where(ToolCall.id == call_id, Task.agent_id == agent.id)
    )
    if session is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such paused call.")
    identity = _identity(agent, session)
    expire_stale(db)
    db.commit()
    db.close()
    try:
        return request.app.state.gateway.resume(identity, call_id)
    except ApprovalError as error:
        raise HTTPException(error.status_code, error.message) from None


def _identity(agent: Agent, session: AgentSession) -> CallIdentity:
    return CallIdentity(
        agent_id=agent.id,
        agent_name=agent.name,
        agent_role=agent.role,
        user_id=session.task.user_id,
        session_id=session.id,
        task_id=session.task_id,
        task_description=session.task.description,
        allowed_actions=session.task.allowed_actions,
    )


@router.get("/tool-calls", tags=["tool calls"])
def list_tool_calls(session_id: uuid.UUID, user: CurrentUser, db: Db) -> list[ToolCallView]:
    """The recorded calls of one session, oldest first. Agents cannot read this."""
    return call_views(db, AgentSession.id == session_id, Task.user_id == user.id)


@router.get("/sessions/{session_id}/graph", tags=["tool calls"])
def session_graph(session_id: uuid.UUID, user: CurrentUser, db: Db) -> SessionGraph:
    """Where data came from in this session, and where it could have gone."""
    owned = db.scalar(
        select(AgentSession.id)
        .join(Task)
        .where(AgentSession.id == session_id, Task.user_id == user.id)
    )
    if owned is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no such session.")
    return graph_view(db, session_id)
