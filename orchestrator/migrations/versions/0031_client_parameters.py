"""Store client defaults and peer overrides independently of server settings."""

import sqlalchemy as sa
from alembic import op

revision = "0031_client_parameters"
down_revision = "0030_events_retention"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("instances", sa.Column("client_defaults", sa.JSON(), nullable=True))
    op.add_column("peers", sa.Column("client_overrides", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("peers", "client_overrides")
    op.drop_column("instances", "client_defaults")
