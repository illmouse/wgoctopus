"""Background pruning of audit events with a monotonic metric summary."""

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, text

from .models import Event, EventSummary
from .settings_registry import EVENTS_RETENTION_MAX_DAYS

log = logging.getLogger(__name__)

BATCH_SIZE = 500
INTERVAL_SECONDS = 3600


def retention_cutoff(days, now=None):
    """Return the oldest timestamp to keep; reject values that could overflow timedelta."""
    try:
        days = int(days)
    except (TypeError, ValueError) as exc:
        raise ValueError("events retention must be a positive number of days") from exc
    if days < 1:
        raise ValueError("events retention must be a positive number of days")
    # The registry caps the value, but clamp here too: a stale or hand-written row
    # must never make timedelta(days=...) raise OverflowError.
    days = min(days, EVENTS_RETENTION_MAX_DAYS)
    return (now or datetime.now(UTC)) - timedelta(days=days)


def _naive_utc(value):
    return value.replace(tzinfo=None) if value.tzinfo is None else value.astimezone(UTC).replace(tzinfo=None)


def _begin_write(session):
    """Serialize SQLite readers-then-writers so a batch cannot hit BUSY_SNAPSHOT."""
    if session.get_bind().dialect.name != "sqlite":
        return
    connection = session.connection().connection
    if connection is not None and not connection.dbapi_connection.in_transaction:
        session.execute(text("BEGIN IMMEDIATE"))


def prune_events(session_factory, days, *, batch_size=BATCH_SIZE, now=None, should_stop=None):
    """Delete expired events in bounded batches; one transaction per batch.

    ``should_stop`` is a thread-safe predicate checked between batches so shutdown
    waits for at most the batch already in flight.
    """
    cutoff = retention_cutoff(days, now)
    total = 0
    while True:
        if should_stop is not None and should_stop():
            break
        with session_factory() as session:
            _begin_write(session)
            rows = session.execute(
                select(Event.id, Event.kind, Event.ts)
                .where(Event.ts < cutoff)
                .order_by(Event.ts, Event.id)
                .limit(batch_size)
            ).all()
            if not rows:
                session.rollback()
                break
            session.execute(delete(Event).where(Event.id.in_([row.id for row in rows])))
            folded = {}
            for row in rows:
                count, latest = folded.get(row.kind, (0, None))
                folded[row.kind] = (
                    count + 1,
                    row.ts if latest is None or _naive_utc(row.ts) > _naive_utc(latest) else latest,
                )
            for kind, (count, latest) in folded.items():
                summary = session.get(EventSummary, kind)
                if summary is None:
                    summary = EventSummary(kind=kind, pruned_count=0)
                    session.add(summary)
                summary.pruned_count += count
                if latest is not None and (
                        summary.max_ts is None or _naive_utc(latest) > _naive_utc(summary.max_ts)):
                    summary.max_ts = latest
            session.commit()
            total += len(rows)
    if total:
        log.debug("Pruned %d event(s) older than %s", total, cutoff.isoformat())
    return total


async def retention_loop(stop, session_factory, days_getter, *, interval=INTERVAL_SECONDS):
    """Prune immediately, then periodically, off the event loop and independent of reconcile."""
    while not stop.is_set():
        try:
            await asyncio.to_thread(prune_events, session_factory, days_getter(), should_stop=stop.is_set)
        except Exception:
            log.exception("Event retention run failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except TimeoutError:
            pass
