"""Record explicit provisioning retry lineage."""
import sqlalchemy as sa
from alembic import op

revision = "0037_provision_retry_lineage"
down_revision = "0036_provision_outputs"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("provision_jobs", sa.Column("run_kind", sa.String(), nullable=True))
    op.add_column("provision_jobs", sa.Column("retry_of_job_id", sa.Integer(),
                  sa.ForeignKey("provision_jobs.id", name="fk_provision_job_retry", ondelete="SET NULL"),
                  nullable=True), inline_references=True)


def downgrade():
    op.drop_column("provision_jobs", "retry_of_job_id")
    op.drop_column("provision_jobs", "run_kind")
