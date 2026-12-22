"""Persist placement bind addresses and explicitly approved SSH identities."""
import sqlalchemy as sa
from alembic import op

revision = "0033_node_identity_bind"
down_revision = "0032_provision_handoff"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("placements", sa.Column("bind_ip", sa.String))
    op.create_table(
        "node_identities",
        sa.Column("node_id", sa.Integer, sa.ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("trusted_host", sa.String),
        sa.Column("trusted_port", sa.Integer),
        sa.Column("trusted_key", sa.Text),
        sa.Column("observed_host", sa.String),
        sa.Column("observed_port", sa.Integer),
        sa.Column("observed_key", sa.Text),
        sa.Column("revision", sa.Integer, nullable=False, server_default="0"),
    )


def downgrade():
    op.drop_table("node_identities")
    op.drop_column("placements", "bind_ip")
