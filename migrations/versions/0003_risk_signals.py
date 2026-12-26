"""risk signals"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"


def upgrade() -> None:
    op.create_table(
        "identifier_patterns",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=50), nullable=False),
        sa.Column("template", sa.String(length=100), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_identifier_patterns")),
        sa.UniqueConstraint("name", name=op.f("uq_identifier_patterns_name")),
        schema="firewallagent",
    )
    op.add_column(
        "tool_calls", sa.Column("risk_score", sa.Integer(), nullable=True), schema="firewallagent"
    )
    op.add_column(
        "tool_calls",
        sa.Column(
            "signals", postgresql.JSONB(none_as_null=True, astext_type=sa.Text()), nullable=True
        ),
        schema="firewallagent",
    )
    op.add_column(
        "tool_calls",
        sa.Column(
            "output_labels",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=True,
        ),
        schema="firewallagent",
    )
    op.add_column(
        "tool_calls",
        sa.Column("output_severity", sa.Double(), nullable=True),
        schema="firewallagent",
    )


def downgrade() -> None:
    op.drop_column("tool_calls", "output_severity", schema="firewallagent")
    op.drop_column("tool_calls", "output_labels", schema="firewallagent")
    op.drop_column("tool_calls", "signals", schema="firewallagent")
    op.drop_column("tool_calls", "risk_score", schema="firewallagent")
    op.drop_table("identifier_patterns", schema="firewallagent")
