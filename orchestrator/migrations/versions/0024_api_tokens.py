"""Add api_tokens (named, hashed API tokens, roadmap 8a.4).

Only the table is created here. A pre-existing ``api_token_hash`` setting is an encrypted secret whose
data key is not available inside a migration, so ``api_tokens.adopt_legacy_hash`` moves it into a token
named "migrated" at startup, right after the key is loaded and before the first request is served.

Downgrade drops the table (named tokens are lost; no setting is recreated).
"""
import sqlalchemy as sa
from alembic import op

revision = "0024_api_tokens"
down_revision = "0023_settings"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "api_tokens",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("prefix", sa.String(8), nullable=False),
        sa.Column("scope", sa.String(), nullable=True, server_default="full"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.String(), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_api_tokens_token_hash", "api_tokens", ["token_hash"], unique=True)


def downgrade():
    op.drop_index("ix_api_tokens_token_hash", table_name="api_tokens")
    op.drop_table("api_tokens")
