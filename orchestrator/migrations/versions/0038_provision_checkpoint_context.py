"""Record provisioning inputs used by retry checkpoints."""
import sqlalchemy as sa
from alembic import op

revision = "0038_provision_checkpoint_context"
down_revision = "0037_provision_retry_lineage"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("provision_jobs", sa.Column("checkpoint_context", sa.String(), nullable=True))


def downgrade():
    op.drop_column("provision_jobs", "checkpoint_context")
