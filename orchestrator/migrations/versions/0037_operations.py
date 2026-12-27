"""Add durable local operation attempts."""

import sqlalchemy as sa
from alembic import op

revision = "0037_operations"
down_revision = "0036_resource_coordinator"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "operations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("attempt_id", sa.String(36), nullable=False, unique=True),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("previous_state", sa.String(16)),
        sa.Column("result", sa.JSON()),
        sa.Column("error", sa.Text()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "state IN ('queued', 'running', 'cancelling', 'succeeded', "
            "'failed', 'cancelled', 'interrupted')", name="ck_operation_state"
        ),
    )


def downgrade():
    op.drop_table("operations")
