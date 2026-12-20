"""Remember placements requiring a verified bind acknowledgement."""
import sqlalchemy as sa
from alembic import op

revision = "0034_placement_bind_ack"
down_revision = "0033_node_identity_bind"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("placements", sa.Column("bind_ack_required", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade():
    op.drop_column("placements", "bind_ack_required")
