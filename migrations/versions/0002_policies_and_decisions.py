"""policies and decisions

Existing rows need a value for each new required column. A temporary default supplies it:
old keys last 90 more days, old sessions are expired, and old agents get a role that no
policy names, so they gain no access from the upgrade.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"

TEMPORARY_DEFAULTS = [
    ("users", "key_expires_at"),
    ("agents", "key_expires_at"),
    ("agents", "role"),
    ("agent_sessions", "expires_at"),
]
OLD_STATUSES = "status IN ('received', 'succeeded', 'failed', 'rejected')"
NEW_STATUSES = (
    "status IN ('received', 'succeeded', 'failed', 'rejected', 'blocked', 'awaiting_approval')"
)


def upgrade() -> None:
    op.create_table(
        "policies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("effect", sa.String(length=20), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("conditions", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policies")),
        sa.UniqueConstraint("name", name=op.f("uq_policies_name")),
        schema="firewallagent",
    )
    op.create_table(
        "resource_labels",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("pattern", sa.String(length=500), nullable=False),
        sa.Column("classification", sa.String(length=20), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_resource_labels")),
        sa.UniqueConstraint("pattern", name=op.f("uq_resource_labels_pattern")),
        schema="firewallagent",
    )
    op.create_table(
        "trusted_domains",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_trusted_domains")),
        sa.UniqueConstraint("domain", name=op.f("uq_trusted_domains_domain")),
        schema="firewallagent",
    )
    op.add_column(
        "agent_sessions",
        sa.Column(
            "expires_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        schema="firewallagent",
    )
    op.add_column(
        "agent_sessions",
        sa.Column("call_count", sa.Integer(), server_default="0", nullable=False),
        schema="firewallagent",
    )
    op.add_column(
        "agents",
        sa.Column(
            "key_expires_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now() + interval '90 days'"),
            nullable=False,
        ),
        schema="firewallagent",
    )
    op.add_column(
        "agents",
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        schema="firewallagent",
    )
    op.add_column(
        "agents",
        sa.Column("role", sa.String(length=64), server_default="unassigned", nullable=False),
        schema="firewallagent",
    )
    op.add_column(
        "tasks",
        sa.Column(
            "allowed_actions",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=True,
        ),
        schema="firewallagent",
    )
    op.add_column(
        "tool_calls",
        sa.Column("decision", sa.String(length=20), nullable=True),
        schema="firewallagent",
    )
    op.add_column(
        "tool_calls",
        sa.Column(
            "reasons", postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True
        ),
        schema="firewallagent",
    )
    op.add_column(
        "tool_calls",
        sa.Column("classification", sa.String(length=20), nullable=True),
        schema="firewallagent",
    )
    op.alter_column(
        "tool_calls",
        "status",
        existing_type=sa.VARCHAR(length=16),
        type_=sa.String(length=20),
        existing_nullable=False,
        schema="firewallagent",
    )
    op.add_column(
        "users",
        sa.Column(
            "key_expires_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now() + interval '90 days'"),
            nullable=False,
        ),
        schema="firewallagent",
    )
    op.add_column(
        "users",
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        schema="firewallagent",
    )
    op.add_column(
        "users",
        sa.Column("is_admin", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        schema="firewallagent",
    )
    for table, column in TEMPORARY_DEFAULTS:
        op.alter_column(table, column, server_default=None, schema="firewallagent")
    op.drop_constraint(op.f("ck_tool_calls_status"), "tool_calls", schema="firewallagent")
    op.create_check_constraint(
        op.f("ck_tool_calls_status"), "tool_calls", NEW_STATUSES, schema="firewallagent"
    )


def downgrade() -> None:
    # The old version has no word for these two. In both cases the tool did not run.
    op.execute(
        "UPDATE firewallagent.tool_calls SET status = 'rejected' "
        "WHERE status IN ('blocked', 'awaiting_approval')"
    )
    op.drop_constraint(op.f("ck_tool_calls_status"), "tool_calls", schema="firewallagent")
    op.create_check_constraint(
        op.f("ck_tool_calls_status"), "tool_calls", OLD_STATUSES, schema="firewallagent"
    )
    op.drop_column("users", "is_admin", schema="firewallagent")
    op.drop_column("users", "is_active", schema="firewallagent")
    op.drop_column("users", "key_expires_at", schema="firewallagent")
    op.alter_column(
        "tool_calls",
        "status",
        existing_type=sa.String(length=20),
        type_=sa.VARCHAR(length=16),
        existing_nullable=False,
        schema="firewallagent",
    )
    op.drop_column("tool_calls", "classification", schema="firewallagent")
    op.drop_column("tool_calls", "reasons", schema="firewallagent")
    op.drop_column("tool_calls", "decision", schema="firewallagent")
    op.drop_column("tasks", "allowed_actions", schema="firewallagent")
    op.drop_column("agents", "role", schema="firewallagent")
    op.drop_column("agents", "is_active", schema="firewallagent")
    op.drop_column("agents", "key_expires_at", schema="firewallagent")
    op.drop_column("agent_sessions", "call_count", schema="firewallagent")
    op.drop_column("agent_sessions", "expires_at", schema="firewallagent")
    op.drop_table("trusted_domains", schema="firewallagent")
    op.drop_table("resource_labels", schema="firewallagent")
    op.drop_table("policies", schema="firewallagent")
