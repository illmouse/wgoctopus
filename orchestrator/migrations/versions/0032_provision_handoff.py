"""Persist provisioning bootstrap cleanup checkpoints."""
import sqlalchemy as sa
from alembic import op

revision = "0032_provision_handoff"
down_revision = "0031_client_parameters"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "provision_handoffs",
        sa.Column("node_id", sa.Integer, sa.ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("bootstrap_user", sa.String, nullable=False),
        sa.Column("bootstrap_public_key", sa.Text),
        sa.Column("bootstrap_auth_method", sa.String, nullable=False, server_default="unknown"),
        sa.Column("status", sa.String, nullable=False),
        sa.Column("original_host", sa.String),
        sa.Column("original_port", sa.Integer),
        sa.Column("harden_opt_in", sa.Boolean),
    )

    op.create_table(
        "provision_cleanup_intents",
        sa.Column("node_id", sa.Integer, sa.ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("intent_key", sa.String, nullable=False),
        sa.Column("original_host", sa.String, nullable=False),
        sa.Column("original_port", sa.Integer, nullable=False),
        sa.Column("bootstrap_user", sa.String, nullable=False),
        sa.Column("bootstrap_fingerprint", sa.String, nullable=False),
        sa.Column("management_user", sa.String, nullable=False),
        sa.Column("management_fingerprint", sa.String, nullable=False),
        sa.Column("preimage_digest", sa.String, nullable=False),
        sa.Column("postimage_digest", sa.String, nullable=False),
        sa.Column("recovery_payload_enc", sa.Text),
    )

    op.create_table(
        "provision_candidates",
        sa.Column("node_id", sa.Integer, sa.ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("bootstrap_auth_policy", sa.String, nullable=False, server_default="mixed"),
        sa.Column("bootstrap_public_key", sa.Text),
        sa.Column("context_hash", sa.String, nullable=False),
        sa.Column("public_key", sa.Text, nullable=False),
        sa.Column("fingerprint", sa.String, nullable=False),
        sa.Column("private_key_enc", sa.Text, nullable=False),
    )


def downgrade():
    op.drop_table("provision_candidates")
    op.drop_table("provision_cleanup_intents")
    op.drop_table("provision_handoffs")
