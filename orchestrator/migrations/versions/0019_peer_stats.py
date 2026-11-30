"""Persist peer snapshots and cumulative traffic totals."""
import sqlalchemy as sa
from alembic import op

revision = "0019_peer_stats"
down_revision = "0018_user_instance_access"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "peer_stats",
        sa.Column(
            "peer_id", sa.Integer(),
            sa.ForeignKey("peers.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("latest_handshake", sa.DateTime(timezone=True), nullable=True),
        sa.Column("endpoint", sa.String(), nullable=True),
        sa.Column("online", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("rx_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("tx_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("rx_total", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("tx_total", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("stale", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_table(
        "peer_stats_history",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "peer_id", sa.Integer(),
            sa.ForeignKey("peers.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("rx_total", sa.BigInteger(), nullable=False),
        sa.Column("tx_total", sa.BigInteger(), nullable=False),
        sa.Column("online", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("peer_id", "ts", name="uq_peer_stats_history_peer_ts"),
    )
    op.create_index("ix_peer_stats_history_ts", "peer_stats_history", ["ts"])
    op.create_index(
        "ix_peer_stats_history_peer_ts", "peer_stats_history", ["peer_id", "ts"]
    )


def downgrade():
    op.drop_index("ix_peer_stats_history_peer_ts", table_name="peer_stats_history")
    op.drop_index("ix_peer_stats_history_ts", table_name="peer_stats_history")
    op.drop_table("peer_stats_history")
    op.drop_table("peer_stats")
