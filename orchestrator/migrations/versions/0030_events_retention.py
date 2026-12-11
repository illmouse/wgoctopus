"""Event retention: avoid id reuse, index the keyset order, persist pruned totals.

SQLite reuses the largest ROWID after every row is deleted unless the table is
declared AUTOINCREMENT. The alert dispatcher's ``alert_state.last_event_id``
cursor must not skip a new event in that case, so the events table is rebuilt
with AUTOINCREMENT and its sequence is floored at the legacy alert cursor and
the largest old id. ``event_summary`` keeps per-kind pruned counts and the
latest pruned timestamp so Prometheus counters stay monotonic.

Revision ID: 0030_events_retention
Revises: 0029_telegram_notifications
"""

import sqlalchemy as sa
from alembic import op

revision = "0030_events_retention"
down_revision = "0029_telegram_notifications"
branch_labels = None
depends_on = None


def _event_columns(autoincrement):
    return (
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=autoincrement),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("subject", sa.String(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )


def _sequence_floor(bind):
    old_max = bind.execute(sa.text("SELECT COALESCE(MAX(id), 0) FROM events")).scalar() or 0
    cursor = bind.execute(sa.text("SELECT value FROM alert_state WHERE key = 'last_event_id'")).scalar()
    try:
        cursor = int(cursor)
    except (TypeError, ValueError):
        cursor = 0
    return max(int(old_max), cursor)


def _rebuild_events(bind, *, autoincrement):
    op.rename_table("events", "events_old")
    op.create_table("events", *_event_columns(autoincrement), sqlite_autoincrement=autoincrement)
    bind.execute(sa.text("INSERT INTO events (id, ts, kind, subject, data) "
                         "SELECT id, ts, kind, subject, data FROM events_old"))
    op.drop_table("events_old")


def upgrade():
    bind = op.get_bind()
    op.create_table(
        "event_summary",
        sa.Column("kind", sa.String(), primary_key=True),
        sa.Column("pruned_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("max_ts", sa.DateTime(timezone=True)),
    )
    with op.batch_alter_table("node_observed") as batch:
        batch.add_column(sa.Column("last_connectivity_event", sa.String(), nullable=True))
    # Backfill the pruned-event-safe dedup state from the still-present history in
    # one grouped scan, then apply it per observed row.
    latest_events = bind.execute(sa.text(
        "SELECT e.subject, e.kind FROM events e JOIN ("
        "SELECT subject, MAX(id) AS max_id FROM events "
        "WHERE kind IN ('node.unreachable', 'node.recovered') GROUP BY subject"
        ") latest ON e.id = latest.max_id"
    )).all()
    by_subject = {str(subject): kind for subject, kind in latest_events}
    updates = [
        {"kind": by_subject[str(node_id)], "node_id": node_id}
        for (node_id,) in bind.execute(sa.text("SELECT node_id FROM node_observed")).all()
        if str(node_id) in by_subject
    ]
    if updates:
        bind.execute(
            sa.text("UPDATE node_observed SET last_connectivity_event = :kind WHERE node_id = :node_id"),
            updates,
        )

    if bind.dialect.name == "sqlite":
        floor = _sequence_floor(bind)
        _rebuild_events(bind, autoincrement=True)
        op.create_index("ix_events_ts_id", "events", ["ts", "id"])
        existing = bind.execute(sa.text("SELECT seq FROM sqlite_sequence WHERE name = 'events'")).scalar() or 0
        bind.execute(sa.text("DELETE FROM sqlite_sequence WHERE name = 'events'"))
        bind.execute(sa.text("INSERT INTO sqlite_sequence (name, seq) VALUES ('events', :seq)"),
                     {"seq": max(floor, int(existing))})
    else:
        op.create_index("ix_events_ts_id", "events", ["ts", "id"])


def downgrade():
    bind = op.get_bind()
    op.drop_index("ix_events_ts_id", table_name="events")
    if bind.dialect.name == "sqlite":
        _rebuild_events(bind, autoincrement=False)
    with op.batch_alter_table("node_observed") as batch:
        batch.drop_column("last_connectivity_event")
    op.drop_table("event_summary")
