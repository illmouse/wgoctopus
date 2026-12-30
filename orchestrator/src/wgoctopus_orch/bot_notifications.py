"""Persistent outbox for Telegram messages about approved access requests.

The orchestrator never owns the Telegram token. It only queues the intent here;
the bot claims due rows over its authenticated API channel and reports the
delivery result back. Claiming uses a short lease so a crashed bot does not
leave a row stuck, while bounded attempts stop an undeliverable recipient from
blocking later ones. Delivery is at-least-once: a crash after Telegram accepted
a message but before its ACK commits can produce a duplicate.
"""

from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from .models import Event, TelegramNotification, now_utc

MAX_ATTEMPTS = 5
LEASE_SECONDS = 120
BACKOFF_SECONDS = 30
MAX_BACKOFF_SECONDS = 3600


def notify_for_approval(header, admin_tg_id):
    """Decide whether an approval should queue a bot notification.

    ``0``/``1`` are the explicit compatibility signal from a new bot. Legacy
    callers send no header: the old bot already sent the message inline, so only
    decisions without a Telegram admin (the web UI) are queued to avoid a
    staggered-deployment duplicate.
    """
    if header == "0":
        return False
    if header == "1":
        return True
    return admin_tg_id is None


def _existing(session, request_id):
    return session.scalar(
        select(TelegramNotification).where(TelegramNotification.request_id == request_id)
    )


def has_web_approval_evidence(session, request, *, before=timedelta(minutes=1),
                              after=timedelta(minutes=10)):
    """Check the Web UI audit trail around the decision timestamp.

    An absent Telegram admin id is not enough: the decision may have come from
    an API caller. The Web UI writes ``web.request_approve`` right after the
    approval, and that event is pruned by the normal events retention (7 days by
    default), so old approvals are rejected cleanly rather than guessed.
    """
    if request.decided_at is None:
        return False
    events = session.scalars(
        select(Event).where(
            Event.kind == "web.request_approve",
            Event.ts >= request.decided_at - before,
            Event.ts <= request.decided_at + after,
        )
    ).all()
    return any(str((event.data or {}).get("request_id")) == str(request.id)
               for event in events)


def enqueue_decision(session, request, *, kind, limit=None, language=None):
    """Queue one approval message per request, atomically with the approval."""
    existing = _existing(session, request.id)
    if existing is not None:
        return existing
    row = TelegramNotification(
        request_id=request.id,
        tg_id=request.tg_id,
        username=request.username,
        language=language,
        kind=kind,
        payload={"limit": limit, "instance_name": request.instance_name} if request.type == "limit" else {"limit": limit},
        status="pending",
        attempts=0,
        next_attempt_at=now_utc(),
    )
    try:
        with (session.begin_nested() if session.in_transaction() else session.begin()):
            session.add(row)
            session.flush()
    except IntegrityError:
        # A concurrent enqueue won the unique(request_id) race.
        existing = _existing(session, request.id)
        if existing is not None:
            return existing
        raise
    return row


def enqueue_access_approved(session, request, *, limit=None, language=None):
    return enqueue_decision(session, request, kind="access_approved", limit=limit, language=language)


def claim(session, limit=1):
    """Lease up to ``limit`` due rows for the bot, ordered oldest first.

    The conditional UPDATE gives each lease a new ``attempts`` generation. A
    concurrent or stale worker cannot claim the same lease, and its ACK is
    rejected by :func:`acknowledge`.
    """
    now = now_utc()
    # A sender that died at the attempt limit must not be retried forever.
    session.execute(
        update(TelegramNotification)
        .where(
            TelegramNotification.status == "sending",
            TelegramNotification.lease_until <= now,
            TelegramNotification.attempts >= MAX_ATTEMPTS,
        )
        .values(status="failed", lease_until=None, last_error="delivery lease expired")
        .execution_options(synchronize_session=False)
    )
    due = (
        (TelegramNotification.status == "pending")
        & (TelegramNotification.next_attempt_at <= now)
        & (TelegramNotification.attempts < MAX_ATTEMPTS)
    ) | (
        (TelegramNotification.status == "sending")
        & (TelegramNotification.lease_until <= now)
        & (TelegramNotification.attempts < MAX_ATTEMPTS)
    )
    candidate_ids = list(
        session.scalars(
            select(TelegramNotification.id)
            .where(due)
            .order_by(TelegramNotification.id)
            .limit(limit)
        )
    )
    claimed_ids = []
    for ident in candidate_ids:
        result = session.execute(
            update(TelegramNotification)
            .where(TelegramNotification.id == ident, due)
            .values(
                status="sending",
                attempts=TelegramNotification.attempts + 1,
                lease_until=now + timedelta(seconds=LEASE_SECONDS),
            )
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            claimed_ids.append(ident)
    if not claimed_ids:
        return []
    session.flush()
    return list(
        session.scalars(
            select(TelegramNotification)
            .where(TelegramNotification.id.in_(claimed_ids))
            .order_by(TelegramNotification.id)
            .execution_options(populate_existing=True)
        )
    )


def acknowledge(session, ident, attempts, *, ok, error=None, permanent=False):
    """CAS on ``(id, status=sending, attempts)`` and record the delivery result.

    Returns ``(row, applied)``. ``applied`` is false for a stale generation, so
    the caller can reject it without touching the newer worker's lease.
    """
    now = now_utc()
    values = {"lease_until": None, "last_error": (error or "")[:500] or None}
    if ok:
        values.update(status="sent", sent_at=now)
    elif permanent or attempts >= MAX_ATTEMPTS:
        values["status"] = "failed"
    else:
        values["status"] = "pending"
        delay = min(BACKOFF_SECONDS * (2 ** max(attempts - 1, 0)), MAX_BACKOFF_SECONDS)
        values["next_attempt_at"] = now + timedelta(seconds=delay)
    result = session.execute(
        update(TelegramNotification)
        .where(
            TelegramNotification.id == ident,
            TelegramNotification.status == "sending",
            TelegramNotification.attempts == attempts,
        )
        .values(**values)
        .execution_options(synchronize_session=False)
    )
    row = session.get(TelegramNotification, ident, populate_existing=True)
    return row, result.rowcount == 1
