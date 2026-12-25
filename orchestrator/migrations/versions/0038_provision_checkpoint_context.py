"""Record provisioning inputs used by retry checkpoints."""
import sqlalchemy as sa
from alembic import op

revision = "0038_provision_checkpoint_context"
down_revision = "0037_provision_retry_lineage"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE alembic_version ALTER COLUMN version_num TYPE VARCHAR(255)")
    op.add_column("provision_jobs", sa.Column("checkpoint_context", sa.String(), nullable=True))


def downgrade():
    op.drop_column("provision_jobs", "checkpoint_context")
