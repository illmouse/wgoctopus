"""Record failures proven to precede provisioning effects."""
import sqlalchemy as sa
from alembic import op

revision = "0039_provision_preflight"
down_revision = "0038_provision_checkpoint_context"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("provision_jobs", sa.Column("preflight_no_effect", sa.Boolean(), nullable=True))


def downgrade():
    op.drop_column("provision_jobs", "preflight_no_effect")
