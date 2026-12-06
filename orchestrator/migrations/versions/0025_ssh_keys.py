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
    # Plain ALTER, not batch_alter_table: a batch rebuild drops `nodes`, and with foreign_keys=ON the
    # ON DELETE CASCADE children (revisions, observed state, placements, provision jobs) are wiped.
    op.execute("ALTER TABLE nodes ADD COLUMN ssh_key_id INTEGER REFERENCES ssh_keys(id) ON DELETE RESTRICT")
    op.create_index("ix_nodes_ssh_key_id", "nodes", ["ssh_key_id"])


def downgrade():
    op.drop_index("ix_nodes_ssh_key_id", table_name="nodes")
    op.execute("ALTER TABLE nodes DROP COLUMN ssh_key_id")
    op.drop_table("ssh_keys")
