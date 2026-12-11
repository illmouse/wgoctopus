"""Persistent Telegram notification outbox for approved registrations."""
import sqlalchemy as sa
from alembic import op

revision = "0029_telegram_notifications"
down_revision = "0028_ssh_key_rotation"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "telegram_notifications",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("request_id", sa.Integer(),
                  sa.ForeignKey("user_requests.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tg_id", sa.Integer(), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=True),
        sa.Column("language", sa.String(length=8), nullable=True),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("request_id", name="uq_telegram_notifications_request"),
        sa.CheckConstraint("status IN ('pending','sending','sent','failed')",
                           name="ck_telegram_notifications_status"),
        sa.CheckConstraint("attempts >= 0", name="ck_telegram_notifications_attempts"),
    )
    op.create_index("ix_telegram_notifications_due", "telegram_notifications",
                    ["status", "next_attempt_at"])


def downgrade():
    op.drop_index("ix_telegram_notifications_due", table_name="telegram_notifications")
    op.drop_table("telegram_notifications")
