"""Grant users access to individual instances."""
import sqlalchemy as sa
from alembic import op

revision = "0018_user_instance_access"
down_revision = "0017_unified_users"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "user_instance_access",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("instance_id", sa.Integer(), sa.ForeignKey("instances.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_limit", sa.Integer(), nullable=True),
        sa.UniqueConstraint("user_id", "instance_id", name="uq_user_instance_access_user_instance"),
        sa.CheckConstraint("device_limit IS NULL OR device_limit >= -1", name="ck_user_instance_access_device_limit"),
    )
    bind = op.get_bind()
    users = sa.table("users", sa.column("id", sa.Integer()), sa.column("username", sa.String()),
                     sa.column("config_limit", sa.Integer()))
    instances = sa.table("instances", sa.column("id", sa.Integer()))
    peers = sa.table("peers", sa.column("user_id", sa.Integer()), sa.column("instance_id", sa.Integer()))
    access = sa.table("user_instance_access", sa.column("user_id", sa.Integer()),
                      sa.column("instance_id", sa.Integer()), sa.column("device_limit", sa.Integer()))
    instance_ids = list(bind.execute(sa.select(instances.c.id)).scalars())
    rows = []
    for user in bind.execute(sa.select(users).where(users.c.username != "system")).mappings():
        owned = set(bind.execute(
            sa.select(peers.c.instance_id).where(peers.c.user_id == user["id"]).distinct()
        ).scalars())
        if len(instance_ids) == 1:
            owned.add(instance_ids[0])
        rows.extend({"user_id": user["id"], "instance_id": instance_id, "device_limit": user["config_limit"]}
                    for instance_id in owned)
    if rows:
        op.bulk_insert(access, rows)


def downgrade():
    op.drop_table("user_instance_access")
