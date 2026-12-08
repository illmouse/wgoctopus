"""Per-node management SSH key rotation timestamp.

Plain add_column/drop_column: never batch_alter_table on nodes (SQLite rebuild cascades into
children, see 0025).
"""
import sqlalchemy as sa
from alembic import op

revision = "0028_ssh_key_rotation"
down_revision = "0027_node_addresses"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("nodes", sa.Column("ssh_key_rotated_at", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    op.drop_column("nodes", "ssh_key_rotated_at")
