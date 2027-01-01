"""Persist revision-ahead quarantine separately from transient observations."""

import sqlalchemy as sa
from alembic import op

revision = "0040_revision_quarantine"
down_revision = "0039_execution_records"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("node_observed", sa.Column("quarantine_node_revision", sa.BigInteger(), nullable=True))
    # Only observations after the latest release can quarantine again. Zero
    # is the fail-closed sentinel for a quarantine without a known revision.
    op.execute("""
        WITH released AS (
            SELECT subject, MAX(id) AS event_id FROM events
            WHERE kind = 'node.revision_quarantine_released' AND subject IS NOT NULL
            GROUP BY subject
        ), latest_ahead AS (
            SELECT events.subject, MAX(events.id) AS event_id FROM events
            LEFT JOIN released ON released.subject = events.subject
            WHERE ((events.kind = 'reconcile.error' AND json_extract(events.data, '$.error_kind') = 'revision_ahead')
                OR (events.kind = 'node.blocked' AND json_extract(events.data, '$.kind') = 'BLOCKED_REVISION_AHEAD'))
              AND (released.event_id IS NULL OR events.id > released.event_id)
            GROUP BY events.subject
        )
        UPDATE node_observed
        SET quarantine_node_revision = COALESCE((
            SELECT CASE WHEN json_type(events.data, '$.node_revision') = 'integer'
                          AND json_extract(events.data, '$.node_revision') BETWEEN 1 AND 9223372036854775807
                        THEN json_extract(events.data, '$.node_revision') END
            FROM latest_ahead JOIN events ON events.id = latest_ahead.event_id
            WHERE latest_ahead.subject = CAST(node_observed.node_id AS TEXT)
        ), 0)
        WHERE CAST(node_id AS TEXT) IN (SELECT subject FROM latest_ahead)
           OR (state = 'BLOCKED_REVISION_AHEAD'
               AND CAST(node_id AS TEXT) NOT IN (SELECT subject FROM released))
    """)


def downgrade():
    op.drop_column("node_observed", "quarantine_node_revision")
