"""Create resource admission queues."""

import sqlalchemy as sa
from alembic import op

revision = "0036_resource_coordinator"
down_revision = "0035_verified_bind_ack"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "coordinator_resources",
        sa.Column("resource_id", sa.String(), primary_key=True),
        sa.Column("next_sequence", sa.Integer(), nullable=False),
    )
    op.create_table(
        "coordinator_tickets",
        sa.Column("ticket_id", sa.String(), primary_key=True),
        sa.Column(
            "resource_id",
            sa.String(),
            sa.ForeignKey("coordinator_resources.resource_id"),
            nullable=False,
        ),
        sa.Column("operation_id", sa.String(), nullable=False),
        sa.Column("attempt_id", sa.String(), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(), nullable=False),
        sa.UniqueConstraint("operation_id", name="uq_coordinator_operation"),
        sa.UniqueConstraint("attempt_id", name="uq_coordinator_attempt"),
        sa.UniqueConstraint("resource_id", "sequence", name="uq_coordinator_sequence"),
        sa.CheckConstraint(
            "state IN ('waiting', 'active', 'cancelled', 'released')",
            name="ck_coordinator_ticket_state",
        ),
    )
    op.create_index(
        "uq_coordinator_active",
        "coordinator_tickets",
        ["resource_id"],
        unique=True,
        sqlite_where=sa.text("state = 'active'"),
        postgresql_where=sa.text("state = 'active'"),
    )
    op.create_index(
        "ix_coordinator_queue", "coordinator_tickets", ["resource_id", "state", "sequence"]
    )


def downgrade():
    op.drop_index("ix_coordinator_queue", table_name="coordinator_tickets")
    op.drop_index("uq_coordinator_active", table_name="coordinator_tickets")
    op.drop_table("coordinator_tickets")
    op.drop_table("coordinator_resources")
