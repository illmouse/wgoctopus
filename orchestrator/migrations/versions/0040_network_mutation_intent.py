"""Reserve interrupted network writes for manual recovery."""
import sqlalchemy as sa
from alembic import op

revision = '0040_network_mutation_intent'
down_revision = '0039_provision_preflight'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('provision_jobs', sa.Column('network_mutation_intent', sa.JSON(), nullable=True))
    op.execute("""UPDATE provision_jobs SET network_mutation_intent = '{"legacy": true}'
        WHERE state IN ('running', 'failed', 'cancelled') AND EXISTS
        (SELECT 1 FROM provision_steps WHERE provision_steps.job_id = provision_jobs.id
         AND provision_steps.name = 'addresses' AND provision_steps.state IN ('running', 'failed'))""")


def downgrade():
    if op.get_bind().execute(sa.text("SELECT count(*) FROM provision_jobs WHERE network_mutation_intent IS NOT NULL")).scalar_one():
        raise RuntimeError('network mutation intents must not be discarded by downgrade')
    op.drop_column('provision_jobs', 'network_mutation_intent')
