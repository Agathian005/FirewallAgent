"""audit and governance

Calls that were paused before this version had no way to be approved, so they expire.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"

OLD_STATUSES = (
    "status IN ('received', 'succeeded', 'failed', 'rejected', 'blocked', 'awaiting_approval')"
)
NEW_STATUSES = OLD_STATUSES[:-1] + ", 'approved', 'denied', 'expired')"


def _allow_statuses(condition: str) -> None:
    name = op.f("ck_tool_calls_status")
    op.drop_constraint(name, "tool_calls", schema="firewallagent", type_="check")
    op.create_check_constraint(name, "tool_calls", condition, schema="firewallagent")


def upgrade() -> None:
    op.create_table(
        "audit_events",
        sa.Column("seq", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("hash", sa.String(length=64), nullable=False),
        sa.Column("call_id", sa.Uuid(), nullable=True),
        sa.Column("session_id", sa.Uuid(), nullable=True),
        sa.PrimaryKeyConstraint("seq", name=op.f("pk_audit_events")),
        schema="firewallagent",
    )
    op.create_index(
        op.f("ix_audit_events_call_id"),
        "audit_events",
        ["call_id"],
        unique=False,
        schema="firewallagent",
    )
    op.create_index(
        op.f("ix_audit_events_session_id"),
        "audit_events",
        ["session_id"],
        unique=False,
        schema="firewallagent",
    )
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("session_id", sa.Uuid(), nullable=False),
        sa.Column(
            "opened_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.Column("blocked_calls", sa.Integer(), nullable=False),
        sa.Column("highest_risk", sa.Integer(), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_by", sa.Uuid(), nullable=True),
        sa.Column("verdict", sa.String(length=20), nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(
            ["closed_by"], ["firewallagent.users.id"], name=op.f("fk_incidents_closed_by")
        ),
        sa.ForeignKeyConstraint(
            ["session_id"],
            ["firewallagent.agent_sessions.id"],
            name=op.f("fk_incidents_session_id"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_incidents")),
        schema="firewallagent",
    )
    op.create_index(
        op.f("ix_incidents_session_id"),
        "incidents",
        ["session_id"],
        unique=False,
        schema="firewallagent",
    )
    op.create_index(
        "uq_incidents_one_open",
        "incidents",
        ["session_id"],
        unique=True,
        schema="firewallagent",
        postgresql_where=sa.text("closed_at IS NULL"),
    )
    op.create_table(
        "approvals",
        sa.Column("tool_call_id", sa.Uuid(), nullable=False),
        sa.Column("state", sa.String(length=20), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_by", sa.Uuid(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.CheckConstraint(
            "state IN ('pending', 'approved', 'used', 'rejected', 'expired')",
            name=op.f("ck_approvals_state"),
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["firewallagent.users.id"], name=op.f("fk_approvals_decided_by")
        ),
        sa.ForeignKeyConstraint(
            ["tool_call_id"],
            ["firewallagent.tool_calls.id"],
            name=op.f("fk_approvals_tool_call_id"),
        ),
        sa.PrimaryKeyConstraint("tool_call_id", name=op.f("pk_approvals")),
        schema="firewallagent",
    )
    op.create_index(
        op.f("ix_approvals_state"), "approvals", ["state"], unique=False, schema="firewallagent"
    )
    op.add_column(
        "tool_calls",
        sa.Column(
            "pending_arguments",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=True,
        ),
        schema="firewallagent",
    )
    op.add_column(
        "users",
        sa.Column("is_approver", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        schema="firewallagent",
    )
    _allow_statuses(NEW_STATUSES)
    op.execute(
        "UPDATE firewallagent.tool_calls SET status = 'expired', finished_at = now() "
        "WHERE status = 'awaiting_approval'"
    )
    # The log can be added to and nothing else. The owner of the table could remove this
    # trigger, so it stops accidents and simple attacks; the hash chain reveals the rest.
    op.execute(
        "CREATE FUNCTION firewallagent.refuse_change() RETURNS trigger LANGUAGE plpgsql AS "
        "$$ BEGIN RAISE EXCEPTION 'the audit log is append-only'; END $$"
    )
    op.execute(
        "CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON firewallagent.audit_events "
        "FOR EACH ROW EXECUTE FUNCTION firewallagent.refuse_change()"
    )
    op.execute(
        "CREATE TRIGGER no_truncate BEFORE TRUNCATE ON firewallagent.audit_events "
        "FOR EACH STATEMENT EXECUTE FUNCTION firewallagent.refuse_change()"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE firewallagent.tool_calls SET status = 'blocked' "
        "WHERE status IN ('approved', 'denied', 'expired')"
    )
    _allow_statuses(OLD_STATUSES)
    op.drop_column("users", "is_approver", schema="firewallagent")
    op.drop_column("tool_calls", "pending_arguments", schema="firewallagent")
    op.drop_index(op.f("ix_approvals_state"), table_name="approvals", schema="firewallagent")
    op.drop_table("approvals", schema="firewallagent")
    op.drop_index(
        "uq_incidents_one_open",
        table_name="incidents",
        schema="firewallagent",
        postgresql_where=sa.text("closed_at IS NULL"),
    )
    op.drop_index(op.f("ix_incidents_session_id"), table_name="incidents", schema="firewallagent")
    op.drop_table("incidents", schema="firewallagent")
    op.drop_index(
        op.f("ix_audit_events_session_id"), table_name="audit_events", schema="firewallagent"
    )
    op.drop_index(
        op.f("ix_audit_events_call_id"), table_name="audit_events", schema="firewallagent"
    )
    op.drop_table("audit_events", schema="firewallagent")
    op.execute("DROP FUNCTION firewallagent.refuse_change()")
