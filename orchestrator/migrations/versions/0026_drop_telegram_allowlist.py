"""Drop the telegram_allowed_user_ids and client_endpoint_host settings rows.

Bot access now comes from users with a linked Telegram id and an admin/operator role. A stored global
client_endpoint_host is copied to instances that have no endpoint_host of their own before it is removed.
Downgrade is a no-op (the removed values are not restored).
"""
import json

import sqlalchemy as sa
from alembic import op

revision = "0026_drop_telegram_allowlist"
down_revision = "0025_ssh_keys"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    raw = bind.execute(sa.text("SELECT value FROM settings WHERE key = 'client_endpoint_host'")).scalar()
    host = json.loads(raw) if isinstance(raw, str) else raw
    if isinstance(host, str) and host:
        bind.execute(sa.text("UPDATE instances SET endpoint_host = :h WHERE endpoint_host IS NULL"), {"h": host})
    bind.execute(sa.text("DELETE FROM settings WHERE key IN ('telegram_allowed_user_ids', 'client_endpoint_host')"))


def downgrade():
    pass
