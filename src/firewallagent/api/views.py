"""Turns database rows into response bodies. Used by more than one endpoint."""

import json
import uuid
from typing import Any

from sqlalchemy import ColumnElement, select
from sqlalchemy.orm import Session

from firewallagent.api.schemas import (
    AuditEventView,
    GraphEdge,
    GraphNode,
    SessionGraph,
    ToolCallView,
)
from firewallagent.behaviour.graph import build_graph, leak_paths
from firewallagent.db.models import AgentSession, AuditEvent, Task, ToolCall
from firewallagent.gateway.pipeline import load_history
from firewallagent.policy.store import load_rules


def call_view(call: ToolCall, task: Task) -> ToolCallView:
    return ToolCallView(
        call_id=call.id,
        agent_id=task.agent_id,
        user_id=task.user_id,
        session_id=call.session_id,
        task_id=task.id,
        tool_name=call.tool_name,
        operation=call.operation,
        arguments=call.arguments,
        resource=call.resource,
        destination=call.destination,
        status=call.status,
        decision=call.decision,
        reasons=call.reasons,
        classification=call.classification,
        risk_score=call.risk_score,
        signals=call.signals,
        output_labels=call.output_labels,
        error_code=call.error_code,
        error_message=call.error_message,
        result_summary=call.result_summary,
        received_at=call.received_at,
        finished_at=call.finished_at,
    )


def call_views(db: Session, *where: ColumnElement[bool]) -> list[ToolCallView]:
    rows = db.execute(
        select(ToolCall, Task)
        .join(AgentSession, ToolCall.session_id == AgentSession.id)
        .join(Task, AgentSession.task_id == Task.id)
        .where(*where)
        .order_by(ToolCall.received_at)
    )
    return [call_view(call, task) for call, task in rows]


def graph_view(db: Session, session_id: uuid.UUID) -> SessionGraph:
    graph = build_graph(load_history(db, session_id, load_rules(db)))
    destinations = [name for name, data in graph.nodes(data=True) if data["kind"] == "destination"]
    return SessionGraph(
        nodes=[GraphNode(id=name, **data) for name, data in graph.nodes(data=True)],
        edges=[GraphEdge(source=a, target=b, **data) for a, b, data in graph.edges(data=True)],
        leak_paths=[path for name in destinations for path in leak_paths(graph, name)],
    )


def audit_view(row: AuditEvent) -> AuditEventView:
    try:
        body: dict[str, Any] = json.loads(row.body)
        return AuditEventView(**{**body, "seq": row.seq, "hash": row.hash})
    except (ValueError, TypeError):  # someone edited the entry; the reader must still open
        return AuditEventView(
            seq=row.seq,
            at="1970-01-01T00:00:00Z",
            kind="unreadable",
            actor={},
            call_id=row.call_id,
            session_id=row.session_id,
            data={"text": row.body},
            previous="",
            hash=row.hash,
        )
