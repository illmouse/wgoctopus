"""Add settings and settings_history; move failover_settings into settings rows."""
import json
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0023_settings"
down_revision = "0022_crypto_keys"
branch_labels = None
depends_on = None

# failover_settings column -> settings key
FAILOVER_KEYS = {
    "mode": "failover_mode",
    "down_seconds": "failover_down_seconds",
    "proposal_ttl_seconds": "failover_proposal_ttl_seconds",
    "cooldown_seconds": "failover_cooldown_seconds",
    "eval_interval": "failover_eval_interval",
}


def _decode(raw):
    """JSON column read through raw SQL: text on SQLite, already decoded elsewhere."""
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return raw
    return raw


def upgrade():
    settings = op.create_table(
        "settings",
        sa.Column("key", sa.String(), primary_key=True),
        sa.Column("value", sa.JSON(), nullable=False),
        sa.Column("encrypted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("source", sa.String(), nullable=False, server_default="db"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_by", sa.String(), nullable=True),
    )
    op.create_table(
        "settings_history",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("key", sa.String(), nullable=False),
        sa.Column("old_value", sa.JSON(), nullable=True),
        sa.Column("new_value", sa.JSON(), nullable=True),
        sa.Column("changed", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("source", sa.String(), nullable=False, server_default="db"),
        sa.Column("actor", sa.String(), nullable=True),
    )
    op.create_index("ix_settings_history_key", "settings_history", ["key"])
    bind = op.get_bind()
    row = bind.execute(sa.text(
        "SELECT mode, down_seconds, proposal_ttl_seconds, cooldown_seconds, eval_interval "
        "FROM failover_settings WHERE id = 1")).mappings().first()
    if row is not None:
        now = datetime.now(UTC)
        op.bulk_insert(settings, [
            {"key": key, "value": row[column], "encrypted": False, "source": "db",
             "updated_at": now, "updated_by": "migration"}
            for column, key in FAILOVER_KEYS.items()])
    op.drop_table("failover_settings")


def downgrade():
    op.create_table(
        "failover_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("mode", sa.String(), nullable=False),
        sa.Column("down_seconds", sa.Float(), nullable=False),
        sa.Column("proposal_ttl_seconds", sa.Float(), nullable=False),
        sa.Column("cooldown_seconds", sa.Float(), nullable=False),
        sa.Column("eval_interval", sa.Float(), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_failover_settings_singleton"),
        sa.CheckConstraint("mode IN ('off','confirm','auto')", name="ck_failover_settings_mode"),
        sa.CheckConstraint("down_seconds BETWEEN 1 AND 86400", name="ck_failover_settings_down"),
        sa.CheckConstraint("proposal_ttl_seconds BETWEEN 1 AND 604800", name="ck_failover_settings_ttl"),
        sa.CheckConstraint("cooldown_seconds BETWEEN 0 AND 86400", name="ck_failover_settings_cooldown"),
        sa.CheckConstraint("eval_interval BETWEEN 1 AND 3600", name="ck_failover_settings_interval"),
    )
    bind = op.get_bind()
    rows = {key: value for key, value in bind.execute(sa.text("SELECT key, value FROM settings")).all()
            if key in FAILOVER_KEYS.values()}
    if rows:
        defaults = {"failover_mode": "confirm", "failover_down_seconds": 120, "failover_proposal_ttl_seconds": 900,
                    "failover_cooldown_seconds": 600, "failover_eval_interval": 15}
        values = {}
        for key, default in defaults.items():
            raw = rows.get(key)
            values[key] = default if raw is None else _decode(raw)
        bind.execute(sa.text(
            "INSERT INTO failover_settings (id, mode, down_seconds, proposal_ttl_seconds, cooldown_seconds, eval_interval) "
            "VALUES (1, :mode, :down, :ttl, :cooldown, :interval)"),
            {"mode": values["failover_mode"], "down": float(values["failover_down_seconds"]),
             "ttl": float(values["failover_proposal_ttl_seconds"]), "cooldown": float(values["failover_cooldown_seconds"]),
             "interval": float(values["failover_eval_interval"])})
    op.drop_index("ix_settings_history_key", table_name="settings_history")
    op.drop_table("settings_history")
    op.drop_table("settings")
