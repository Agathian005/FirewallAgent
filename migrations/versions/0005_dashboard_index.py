"""index for reading recent calls"""

from alembic import op

revision = "0005"
down_revision = "0004"


def upgrade() -> None:
    op.create_index(
        "ix_tool_calls_received_at", "tool_calls", ["received_at"], schema="firewallagent"
    )


def downgrade() -> None:
    op.drop_index("ix_tool_calls_received_at", table_name="tool_calls", schema="firewallagent")
