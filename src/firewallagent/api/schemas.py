"""Request and response bodies for the task and event endpoints."""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from firewallagent.domain.decision import Reason
from firewallagent.policy.engine import AllowedAction
from firewallagent.risk.engine import Signal


class TaskCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: uuid.UUID
    description: str = Field(min_length=1, max_length=4000)
    allowed_actions: list[AllowedAction] | None = Field(
        default=None,
        max_length=50,
        description="Limits the task to these actions. Narrows the policies, never widens them.",
    )


class TaskView(BaseModel):
    task_id: uuid.UUID
    session_id: uuid.UUID
    user_id: uuid.UUID
    agent_id: uuid.UUID
    description: str
    allowed_actions: list[AllowedAction] | None
    result: str | None
    is_open: bool
    expires_at: datetime


class TaskResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    result: str = Field(max_length=50_000)


class ToolCallView(BaseModel):
    call_id: uuid.UUID
    agent_id: uuid.UUID
    user_id: uuid.UUID
    session_id: uuid.UUID
    task_id: uuid.UUID
    tool_name: str
    operation: str
    arguments: dict[str, Any]
    resource: str | None
    destination: str | None
    status: str
    decision: str | None
    reasons: list[Reason] | None
    classification: str | None
    risk_score: int | None
    signals: list[Signal] | None
    output_labels: dict[str, int] | None
    error_code: str | None
    error_message: str | None
    result_summary: dict[str, Any] | None
    received_at: datetime
    finished_at: datetime | None


class GraphNode(BaseModel):
    id: str
    kind: str  # resource, call or destination
    tool: str | None = None
    status: str | None = None
    trust: str | None = None
    severity: float | None = None


class GraphEdge(BaseModel):
    source: str
    target: str
    carries_data: bool


class SessionGraph(BaseModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    leak_paths: list[list[str]]  # routes from a sensitive resource to a destination


# At least one visible character.
ReasonText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]


class ApprovalView(BaseModel):
    call: ToolCallView
    state: str
    agent_name: str
    requested_by: str
    task_description: str
    requested_at: datetime
    expires_at: datetime
    decided_by: str | None
    decided_at: datetime | None
    reason: str | None


class DecisionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    reason: ReasonText


class AuditEventView(BaseModel):
    seq: int
    at: datetime
    kind: str
    actor: dict[str, Any]
    call_id: uuid.UUID | None
    session_id: uuid.UUID | None
    data: dict[str, Any]
    previous: str
    hash: str


class ProofView(BaseModel):
    seq: int
    size: int
    hash: str
    path: list[str]


class IncidentView(BaseModel):
    incident_id: uuid.UUID
    session_id: uuid.UUID
    state: Literal["open", "closed"]
    agent_name: str
    requested_by: str
    task_description: str
    opened_at: datetime
    blocked_calls: int
    highest_risk: int
    closed_at: datetime | None
    closed_by: str | None
    verdict: str | None
    note: str | None


class IncidentDetail(IncidentView):
    calls: list[ToolCallView]
    graph: SessionGraph
    audit_events: list[AuditEventView]


class CloseBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["attack", "false_alarm"]
    note: ReasonText
