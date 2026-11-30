"""Store agent image metadata and record installed node image version."""
import sqlalchemy as sa
from alembic import op

revision = "0021_agent_images"
down_revision = "0020_node_revision_history"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("nodes", sa.Column("agent_version", sa.String(length=128)))
    op.add_column("nodes", sa.Column("agent_image_id", sa.String(length=80)))
    op.create_table(
        "agent_images",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("filename", sa.String(length=80), nullable=False),
        sa.Column("image_ref", sa.String(length=512), nullable=False),
        sa.Column("expected_image_id", sa.String(length=80), nullable=False),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade():
    op.drop_table("agent_images")
    op.drop_column("nodes", "agent_image_id")
    op.drop_column("nodes", "agent_version")
