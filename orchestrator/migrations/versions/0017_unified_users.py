"""Merge web and bot identities into users and assign every peer."""
import re

import sqlalchemy as sa
from alembic import op

revision = "0017_unified_users"
down_revision = "0016_node_health_state"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("username", sa.String(64), nullable=False, unique=True),
        sa.Column("role", sa.String(), nullable=False, server_default="user"),
        sa.Column("status", sa.String(), nullable=False, server_default="enabled"),
        sa.Column("language", sa.String(8)),
        sa.Column("config_limit", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("web_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("password_hash", sa.Text()),
        sa.Column("source", sa.String(), nullable=False, server_default="local"),
        sa.Column("subject", sa.Text()),
        sa.Column("tg_username", sa.String(64)),
        sa.Column("tg_id", sa.Integer(), unique=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("role IN ('admin','operator','viewer','user')"),
        sa.CheckConstraint("status IN ('enabled','disabled')"),
        sa.CheckConstraint("source IN ('local','oidc')"),
        sa.CheckConstraint("config_limit >= -1"),
    )
    users = sa.Table("users", sa.MetaData(), autoload_with=bind)
    old_web = sa.Table("web_accounts", sa.MetaData(), autoload_with=bind)
    old_bot = sa.Table("bot_users", sa.MetaData(), autoload_with=bind)
    rows = {}
    for row in bind.execute(sa.select(old_bot)).mappings():
        rows[row["username"].strip().lstrip("@").lower()] = {
            "username": row["username"].strip().lstrip("@").lower(),
            "role": "admin" if row["role"] == "admin" else "user",
            "status": row["status"], "language": row["language"],
            "config_limit": row["config_limit"], "web_enabled": False,
            "source": "local", "tg_username": row["username"].strip().lstrip("@").lower(),
            "tg_id": row["tg_id"], "last_login_at": None,
            "created_at": row["created_at"],
        }
    for row in bind.execute(sa.select(old_web)).mappings():
        username = row["username"].strip().lstrip("@").lower()
        user = rows.setdefault(username, {
            "username": username, "role": row["role"], "status": "enabled",
            "language": None, "config_limit": 3, "web_enabled": bool(row["enabled"]),
            "source": row["source"], "tg_username": None, "tg_id": None,
            "last_login_at": row["last_login_at"], "created_at": row["created_at"],
        })
        user.setdefault("_id", row["id"])
        user.setdefault("_web_ids", []).append(row["id"])
        user.update(password_hash=row["password_hash"], web_enabled=bool(row["enabled"]),
                    source=row["source"], subject=row["subject"],
                    last_login_at=row["last_login_at"])
        # Web roles take precedence when an identity exists in both systems.
        user["role"] = row["role"]
    if not any(row["role"] == "admin" for row in rows.values()):
        from datetime import UTC, datetime
        admin = rows.get("admin")
        if admin:
            admin.update(role="admin", status="enabled", config_limit=-1)
        else:
            rows["admin"] = {
                "username": "admin", "role": "admin", "status": "enabled",
                "language": None, "config_limit": -1, "web_enabled": False,
                "source": "local", "subject": None, "tg_username": None,
                "tg_id": None, "last_login_at": None, "created_at": datetime.now(UTC),
            }
    for row in sorted(rows.values(), key=lambda item: item.get("_id") is None):
        values = {key: value for key, value in row.items() if not key.startswith("_")}
        if row.get("_id") is not None:
            values["id"] = row["_id"]
        user_id = bind.execute(users.insert().values(**values)).inserted_primary_key[0]
        for old_id in row.get("_web_ids", []):
            if old_id != user_id:
                bind.execute(sa.text("UPDATE web_sessions SET account_id=:new WHERE account_id=:old"),
                             {"new": user_id, "old": old_id})
    # Ensure all textual peer owners resolve to an identity.
    peers = sa.Table("peers", sa.MetaData(), autoload_with=bind)
    admin_id = bind.scalar(sa.select(users.c.id).where(users.c.role == "admin").order_by(users.c.id).limit(1))
    system_id = bind.scalar(sa.select(users.c.id).where(users.c.username == "system"))
    if system_id is None:
        from datetime import UTC, datetime
        system_id = bind.execute(users.insert().values(
            username="system", role="viewer", status="disabled", config_limit=0,
            web_enabled=False, source="local", created_at=datetime.now(UTC),
        )).inserted_primary_key[0]
    else:
        bind.execute(users.update().where(users.c.id == system_id).values(
            role="viewer", status="disabled", config_limit=0, web_enabled=False,
            password_hash=None, source="local", subject=None, tg_username=None, tg_id=None,
        ))
    for peer in bind.execute(sa.select(peers.c.owner).distinct()).mappings():
        owner = (peer["owner"] or "").strip().lstrip("@").lower()
        if owner and owner != "__probe__" and re.fullmatch(r"[a-z0-9_]{1,64}", owner) and bind.scalar(
            sa.select(users.c.id).where(users.c.username == owner)
        ) is None:
            from datetime import UTC, datetime
            bind.execute(users.insert().values(
                username=owner, role="user", status="enabled", config_limit=3,
                web_enabled=False, source="local", created_at=datetime.now(UTC),
            ))
    # Drop/replace the old session FK while preserving session ids and tokens.
    with op.batch_alter_table("web_sessions", naming_convention={"fk": "%(table_name)s_%(column_0_name)s_fkey"}) as batch:
        batch.drop_constraint("web_sessions_account_id_fkey", type_="foreignkey")
        batch.create_foreign_key("fk_web_sessions_account_id_users", "users", ["account_id"], ["id"], ondelete="CASCADE")
    # Retain owner as a synchronized compatibility field for existing API clients.
    with op.batch_alter_table("peers", naming_convention={"fk": "%(table_name)s_%(column_0_name)s_fkey"}) as batch:
        batch.add_column(sa.Column(
            "user_id", sa.Integer(), sa.ForeignKey("users.id", name="fk_peers_user_id_users"), nullable=True
        ))
    # SQLite batch add happens above; backfill then enforce NOT NULL.
    peers = sa.Table("peers", sa.MetaData(), autoload_with=bind)
    for peer in bind.execute(sa.select(peers.c.id, peers.c.owner)).mappings():
        owner = (peer["owner"] or "").strip().lstrip("@").lower()
        user_id = system_id if owner == "__probe__" else bind.scalar(sa.select(users.c.id).where(users.c.username == owner)) if owner else admin_id
        canonical = "__probe__" if owner == "__probe__" else bind.scalar(sa.select(users.c.username).where(users.c.id == user_id))
        bind.execute(peers.update().where(peers.c.id == peer["id"]).values(
            user_id=user_id or admin_id, owner=canonical
        ))
    with op.batch_alter_table("peers", naming_convention={"fk": "%(table_name)s_%(column_0_name)s_fkey"}) as batch:
        batch.alter_column("user_id", existing_type=sa.Integer(), nullable=False)
    op.drop_table("web_accounts")
    op.drop_table("bot_users")


def downgrade():
    # Preserve data by rebuilding legacy identity tables before discarding users.
    bind = op.get_bind()
    op.create_table(
        "bot_users", sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("username", sa.String(64), nullable=False, unique=True),
        sa.Column("tg_id", sa.Integer(), unique=True), sa.Column("role", sa.String(), nullable=False),
        sa.Column("config_limit", sa.Integer(), nullable=False), sa.Column("status", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("disabled_at", sa.DateTime(timezone=True)), sa.Column("disabled_by", sa.String()),
        sa.Column("language", sa.String(8)),
    )
    op.create_table(
        "web_accounts", sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("username", sa.String(64), nullable=False, unique=True), sa.Column("password_hash", sa.Text()),
        sa.Column("role", sa.String(), nullable=False), sa.Column("source", sa.String(), nullable=False),
        sa.Column("subject", sa.Text()), sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True)),
    )
    users = sa.Table("users", sa.MetaData(), autoload_with=bind)
    for row in bind.execute(sa.select(users)).mappings():
        if row["role"] in ("admin", "user"):
            bind.execute(sa.table("bot_users", sa.column("id"), sa.column("username"), sa.column("tg_id"), sa.column("role"),
                                  sa.column("config_limit"), sa.column("status"), sa.column("created_at"),
                                  sa.column("language")).insert().values(
                id=row["id"],
                username=row["username"], tg_id=row["tg_id"], role=row["role"],
                config_limit=row["config_limit"], status=row["status"], created_at=row["created_at"],
                language=row["language"]))
        if row["web_enabled"]:
            bind.execute(sa.table("web_accounts", sa.column("id"), sa.column("username"), sa.column("password_hash"),
                                  sa.column("role"), sa.column("source"), sa.column("subject"),
                                  sa.column("enabled"), sa.column("created_at"), sa.column("last_login_at")).insert().values(
                id=row["id"],
                username=row["username"], password_hash=row["password_hash"], role=row["role"],
                source=row["source"], subject=row["subject"], enabled=True,
                created_at=row["created_at"], last_login_at=row["last_login_at"]))
    with op.batch_alter_table("web_sessions", naming_convention={"fk": "%(table_name)s_%(column_0_name)s_fkey"}) as batch:
        batch.drop_constraint("fk_web_sessions_account_id_users", type_="foreignkey")
        batch.create_foreign_key("web_sessions_account_id_fkey", "web_accounts", ["account_id"], ["id"], ondelete="CASCADE")
    with op.batch_alter_table("peers", naming_convention={"fk": "%(table_name)s_%(column_0_name)s_fkey"}) as batch:
        batch.drop_column("user_id")
    op.drop_table("users")
