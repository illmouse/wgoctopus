"""Persist the independently verified management username."""
import sqlalchemy as sa
from alembic import op

revision = "0038_handoff_management_user"
down_revision = "0037_operations"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("provision_handoffs", sa.Column("management_user", sa.String(), nullable=True))


def downgrade():
    op.drop_column("provision_handoffs", "management_user")
