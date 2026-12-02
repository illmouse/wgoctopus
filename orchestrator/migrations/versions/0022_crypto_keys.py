"""Add crypto_keys for envelope encryption (wrapped data key, canary)."""
import sqlalchemy as sa
from alembic import op

revision = "0022_crypto_keys"
down_revision = "0021_agent_images"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "crypto_keys",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("wrapped_dek", sa.Text(), nullable=False),
        sa.Column("canary", sa.Text(), nullable=False),
        sa.Column("kek_fingerprint", sa.String(length=16), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade():
    op.drop_table("crypto_keys")
