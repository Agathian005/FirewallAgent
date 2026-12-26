"""The firewall's own tables, all in the PostgreSQL schema named "firewallagent"."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    MetaData,
    String,
    Text,
    false,
    func,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    metadata = MetaData(
        schema="firewallagent",
        # Fixed names, so a later migration can refer to a constraint.
        naming_convention={
            "ix": "ix_%(table_name)s_%(column_0_name)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s",
            "pk": "pk_%(table_name)s",
        },
    )
    type_annotation_map = {
        datetime: DateTime(timezone=True),
        dict[str, Any]: JSONB,
    }


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    key_expires_at: Mapped[datetime]
    is_active: Mapped[bool] = mapped_column(server_default=true())
    is_admin: Mapped[bool] = mapped_column(server_default=false())  # may change the rules
    is_approver: Mapped[bool] = mapped_column(server_default=false())  # may answer approvals
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    key_expires_at: Mapped[datetime]
    is_active: Mapped[bool] = mapped_column(server_default=true())
    role: Mapped[str] = mapped_column(String(64))  # what policies call this kind of agent
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class Task(Base):
    """What the user asked for. Written by the user, never by the agent."""

    __tablename__ = "tasks"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(User.id), index=True)
    agent_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(Agent.id), index=True)
    description: Mapped[str] = mapped_column(Text)
    # What the user permits in this task. Empty (NULL) means no limit beyond the policies.
    allowed_actions: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB(none_as_null=True))
    result: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class AgentSession(Base):
    """One run of an agent on one task. Tool calls are only accepted while it is open."""

    __tablename__ = "agent_sessions"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    task_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(Task.id), index=True)
    started_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    ended_at: Mapped[datetime | None]
    call_count: Mapped[int] = mapped_column(server_default="0")

    task: Mapped[Task] = relationship()


class ToolCall(Base):
    """One proposed tool call. Written before the tool runs and updated after it."""

    __tablename__ = "tool_calls"
    __table_args__ = (
        CheckConstraint(
            "status IN ('received', 'succeeded', 'failed', 'rejected', 'blocked', "
            "'awaiting_approval', 'approved', 'denied', 'expired')",
            name="status",
        ),
        # Matches the main query: one session's calls, in time order.
        Index("ix_tool_calls_session_id_received_at", "session_id", "received_at"),
        Index("ix_tool_calls_received_at", "received_at"),  # for the dashboard
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(AgentSession.id))
    tool_name: Mapped[str] = mapped_column(String(64))
    operation: Mapped[str] = mapped_column(String(64))
    arguments: Mapped[dict[str, Any]]  # with sensitive values replaced by their kind
    # The full arguments, kept only while the call waits for approval.
    pending_arguments: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    resource: Mapped[str | None] = mapped_column(Text)
    destination: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20))
    # Empty for a malformed call, and for calls made before Phase 2.
    decision: Mapped[str | None] = mapped_column(String(20))
    reasons: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB(none_as_null=True))
    classification: Mapped[str | None] = mapped_column(String(20))
    risk_score: Mapped[int | None]
    signals: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB(none_as_null=True))
    # Kinds and amounts of sensitive data the tool returned, never the values.
    output_labels: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    output_severity: Mapped[float | None]
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)
    result_summary: Mapped[dict[str, Any] | None]
    received_at: Mapped[datetime]
    finished_at: Mapped[datetime | None]


class Approval(Base):
    """A paused call and the answer it got. approval/service.py describes the states."""

    __tablename__ = "approvals"
    __table_args__ = (
        CheckConstraint(
            "state IN ('pending', 'approved', 'used', 'rejected', 'expired')", name="state"
        ),
    )

    tool_call_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(ToolCall.id), primary_key=True)
    state: Mapped[str] = mapped_column(String(20), index=True)
    requested_at: Mapped[datetime] = mapped_column(server_default=func.now())
    expires_at: Mapped[datetime]
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey(User.id))
    decided_at: Mapped[datetime | None]
    reason: Mapped[str | None] = mapped_column(Text)


class Incident(Base):
    """Blocked calls of one session, for a person to look into. At most one is open."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index(
            "uq_incidents_one_open",
            "session_id",
            unique=True,
            postgresql_where=text("closed_at IS NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    session_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(AgentSession.id), index=True)
    opened_at: Mapped[datetime] = mapped_column(server_default=func.now())
    blocked_calls: Mapped[int]
    highest_risk: Mapped[int]
    closed_at: Mapped[datetime | None]
    closed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey(User.id))
    verdict: Mapped[str | None] = mapped_column(String(20))  # attack or false_alarm
    note: Mapped[str | None] = mapped_column(Text)


class AuditEvent(Base):
    """One entry of the audit log. The hash covers body exactly as stored.

    A trigger refuses UPDATE, DELETE and TRUNCATE. The other columns repeat parts of the
    body so that PostgreSQL can search them.
    """

    __tablename__ = "audit_events"

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    body: Mapped[str] = mapped_column(Text)
    hash: Mapped[str] = mapped_column(String(64))
    # No foreign keys: the log must outlive whatever it describes.
    call_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    session_id: Mapped[uuid.UUID | None] = mapped_column(index=True)


class MockEmail(Base):
    """Where the mock email tool "sends" mail. Nothing leaves this table."""

    __tablename__ = "mock_emails"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    tool_call_id: Mapped[uuid.UUID] = mapped_column(ForeignKey(ToolCall.id), unique=True)
    recipient: Mapped[str] = mapped_column(String(254))
    subject: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)
    sent_at: Mapped[datetime] = mapped_column(server_default=func.now())


class PolicyRow(Base):
    """One rule. The engine's Policy class defines what the conditions may hold."""

    __tablename__ = "policies"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    description: Mapped[str] = mapped_column(Text)
    effect: Mapped[str] = mapped_column(String(20))
    enabled: Mapped[bool] = mapped_column(server_default=true())
    conditions: Mapped[dict[str, Any]]


class ResourceLabelRow(Base):
    """How sensitive the resources that match a pattern are."""

    __tablename__ = "resource_labels"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    pattern: Mapped[str] = mapped_column(String(500), unique=True)
    classification: Mapped[str] = mapped_column(String(20))


class TrustedDomainRow(Base):
    """An email domain that data may be sent to."""

    __tablename__ = "trusted_domains"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    domain: Mapped[str] = mapped_column(String(253), unique=True)


class IdentifierPatternRow(Base):
    """A sensitive identifier of your own, as a template such as EMP-###."""

    __tablename__ = "identifier_patterns"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(50), unique=True)
    template: Mapped[str] = mapped_column(String(100))
