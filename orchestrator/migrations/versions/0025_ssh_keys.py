"""Add ssh_keys (management SSH keys kept in the database, roadmap 8a.4) and nodes.ssh_key_id.

``private_key`` and ``passphrase`` hold data-key ciphertext. ``nodes.ssh_key_id`` is reserved for per-node
key selection (roadmap 6a): it is stored and exposed but not used when resolving a connection key yet.
The table uses sqlite_autoincrement so a deleted key's id is never reused.

Downgrade drops the column and the table (stored keys are lost).
"""
import sqlalchemy as sa
from alembic import op

revision = "0025_ssh_keys"
down_revision = "0024_api_tokens"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "ssh_keys",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("private_key", sa.Text(), nullable=False),
        sa.Column("passphrase", sa.Text(), nullable=True),
        sa.Column("fingerprint", sa.String(), nullable=False),
        sa.Column("source", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(), nullable=False),
        sqlite_autoincrement=True,
    )
    with op.batch_alter_table("nodes", naming_convention={"fk": "%(table_name)s_%(column_0_name)s_fkey"}) as batch:
        batch.add_column(sa.Column("ssh_key_id", sa.Integer(), nullable=True))
        batch.create_foreign_key("fk_nodes_ssh_key_id_ssh_keys", "ssh_keys", ["ssh_key_id"], ["id"],
                                 ondelete="RESTRICT")
        batch.create_index("ix_nodes_ssh_key_id", ["ssh_key_id"])


def downgrade():
    with op.batch_alter_table("nodes", naming_convention={"fk": "%(table_name)s_%(column_0_name)s_fkey"}) as batch:
        batch.drop_index("ix_nodes_ssh_key_id")
        batch.drop_constraint("fk_nodes_ssh_key_id_ssh_keys", type_="foreignkey")
        batch.drop_column("ssh_key_id")
    op.drop_table("ssh_keys")
