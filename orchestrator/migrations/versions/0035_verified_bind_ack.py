"""Store verified applied bind acknowledgements."""
import sqlalchemy as sa
from alembic import op

revision = "0035_verified_bind_ack"
down_revision = "0034_placement_bind_ack"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("node_observed") as batch:
        batch.add_column(sa.Column("bind_ack_revision", sa.Integer()))
        batch.add_column(sa.Column("bind_ack_history_id", sa.Integer()))
        batch.add_column(sa.Column("bind_ack_history_checksum", sa.String(64)))
        batch.add_column(sa.Column("bind_ack_agent_checksum", sa.String(64)))
        batch.add_column(sa.Column("bind_ack_map", sa.JSON()))
        batch.create_foreign_key("fk_bind_ack_history", "node_revision_history", ["bind_ack_history_id"], ["id"], ondelete="SET NULL")


def downgrade():
    with op.batch_alter_table("node_observed") as batch:
        batch.drop_constraint("fk_bind_ack_history", type_="foreignkey")
        for column in ("bind_ack_map", "bind_ack_agent_checksum", "bind_ack_history_checksum", "bind_ack_history_id", "bind_ack_revision"):
            batch.drop_column(column)
