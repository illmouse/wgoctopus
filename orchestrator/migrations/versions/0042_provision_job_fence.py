"""Store the fence identity associated with a provisioning job."""

import sqlalchemy as sa
from alembic import op

revision = "0042_provision_job_fence"
down_revision = "0041_node_operation_fence"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("provision_jobs", sa.Column("fence_owner", sa.String(36), nullable=True))
    op.add_column("provision_jobs", sa.Column("fence_generation", sa.BigInteger(), nullable=True))


def downgrade():
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(sa.text("LOCK TABLE provision_jobs IN ACCESS EXCLUSIVE MODE"))
    elif connection.dialect.name == "sqlite":
        if not connection.in_transaction():
            connection.exec_driver_sql("BEGIN IMMEDIATE")
        connection.execute(sa.text("UPDATE provision_jobs SET id=id WHERE 1=0"))
    else:
        raise RuntimeError("unsupported database for provision job fence downgrade")
    if connection.execute(sa.text(
        "SELECT 1 FROM provision_jobs WHERE fence_owner IS NOT NULL "
        "OR fence_generation IS NOT NULL LIMIT 1"
    )).first():
        raise RuntimeError("refusing to discard provision job fence identity")
    op.drop_column("provision_jobs", "fence_generation")
    op.drop_column("provision_jobs", "fence_owner")
