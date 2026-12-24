"""Persist provisioning step outputs and handoff origin."""
import sqlalchemy as sa
from alembic import op

revision = "0036_provision_outputs"
down_revision = "0035_verified_bind_ack"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("provision_handoffs") as batch:
        batch.add_column(sa.Column("origin_job_id", sa.Integer()))
        batch.create_foreign_key("fk_handoff_origin_job", "provision_jobs",
                                 ["origin_job_id"], ["id"], ondelete="SET NULL")
    op.add_column("provision_steps", sa.Column("outputs", sa.JSON()))


def downgrade():
    op.drop_column("provision_steps", "outputs")
    with op.batch_alter_table("provision_handoffs") as batch:
        batch.drop_constraint("fk_handoff_origin_job", type_="foreignkey")
        batch.drop_column("origin_job_id")
