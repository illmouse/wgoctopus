"""Attach limit requests to an instance."""
import sqlalchemy as sa
from alembic import op

revision = "0039_request_instance"
down_revision = "0038_handoff_management_user"
branch_labels = None
depends_on = None

def upgrade():
    if op.get_bind().dialect.name == "sqlite":
        op.execute("ALTER TABLE user_requests ADD COLUMN instance_id INTEGER REFERENCES instances(id) ON DELETE SET NULL")
    else:
        op.add_column("user_requests", sa.Column("instance_id", sa.Integer(), sa.ForeignKey("instances.id", ondelete="SET NULL"), nullable=True))
    op.add_column("user_requests", sa.Column("instance_name", sa.String(), nullable=True))
    predicate = sa.text("type = 'limit' AND status = 'pending' AND instance_id IS NOT NULL")
    op.create_index("uq_pending_limit_request", "user_requests", ["tg_id", "instance_id"], unique=True, sqlite_where=predicate, postgresql_where=predicate)

def downgrade():
    op.drop_index("uq_pending_limit_request", table_name="user_requests")
    op.drop_column("user_requests", "instance_name")
    op.drop_column("user_requests", "instance_id")
