"""Persist encrypted node revision history and pin desired state."""

import sqlalchemy as sa
from alembic import op

revision = "0020_node_revision_history"
down_revision = "0019_peer_stats"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "nodes",
        sa.Column("pinned", sa.Boolean(), server_default=sa.false(), nullable=False),
    )
    op.create_table(
        "node_revision_history",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "node_id", sa.Integer(),
            sa.ForeignKey("nodes.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("checksum", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor", sa.String(128), nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("encrypted_state", sa.Text(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.UniqueConstraint(
            "node_id", "revision", name="uq_node_revision_history_node_revision"
        ),
    )
    op.create_index(
        "ix_node_revision_history_node_created",
        "node_revision_history",
        ["node_id", "created_at"],
    )


def downgrade():
    op.drop_index(
        "ix_node_revision_history_node_created",
        table_name="node_revision_history",
    )
    op.drop_table("node_revision_history")
    op.drop_column("nodes", "pinned")
