"""Persisted per-node operation fencing generations."""
import sqlalchemy as sa
from alembic import op

revision = "0041_node_operation_fence"
down_revision = "0040_network_mutation_intent"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "node_operation_fence",
        sa.Column("node_id", sa.String(length=255), primary_key=True),
        sa.Column("generation", sa.BigInteger(), nullable=False),
        sa.Column("owner", sa.String(length=36), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade():
    connection = op.get_bind()
    if connection.dialect.name == "postgresql":
        connection.execute(sa.text(
            "LOCK TABLE node_operation_fence IN ACCESS EXCLUSIVE MODE"
        ))
    elif connection.dialect.name == "sqlite":
        if not connection.in_transaction():
            connection.exec_driver_sql("BEGIN IMMEDIATE")
        connection.execute(sa.text(
            "UPDATE node_operation_fence SET generation=generation WHERE 1=0"
        ))
    if connection.execute(sa.text("SELECT 1 FROM node_operation_fence LIMIT 1")).first():
        raise RuntimeError("refusing to drop node_operation_fence: generation history exists")
    op.drop_table("node_operation_fence")
