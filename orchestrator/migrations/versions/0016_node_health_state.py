"""Persist node reconciliation state.

Revision ID: 0016
Revises: 0015
"""
import sqlalchemy as sa
from alembic import op

revision = "0016_node_health_state"
down_revision = "0015_failover_settings"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("node_observed", sa.Column("state", sa.String(), nullable=True))
    op.add_column("node_observed", sa.Column("state_changed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    op.drop_column("node_observed", "state_changed_at")
    op.drop_column("node_observed", "state")
