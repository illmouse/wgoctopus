"""Registered IP addresses per node (node_addresses).

Plain create_table/drop_table: never batch_alter_table on nodes (SQLite rebuild cascades into children, see 0025).
"""
import sqlalchemy as sa
from alembic import op

revision = "0027_node_addresses"
down_revision = "0026_drop_telegram_allowlist"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "node_addresses",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("node_id", sa.Integer, sa.ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False),
        sa.Column("address", sa.String, nullable=False),
        sa.Column("prefix_len", sa.Integer),
        sa.Column("interface", sa.String),
        sa.Column("mode", sa.String, nullable=False, server_default="static"),
        sa.Column("gateway", sa.String),
        sa.Column("source", sa.String, nullable=False, server_default="manual"),
        sa.Column("state", sa.String, nullable=False, server_default="unknown"),
        sa.Column("note", sa.String),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("node_id", "address"),
    )
    op.create_index("ix_node_addresses_node_id", "node_addresses", ["node_id"])


def downgrade():
    op.drop_index("ix_node_addresses_node_id", table_name="node_addresses")
    op.drop_table("node_addresses")
