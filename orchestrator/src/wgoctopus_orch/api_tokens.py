"""Named API tokens: the env token (locked, always valid) plus hashed tokens in ``api_tokens``.

A token is ``wgo_<256-bit random>``; only its SHA-256 hex is stored (a fast hash is enough for a
random 256-bit value, and a single indexed lookup by that hash has no timing oracle). The plaintext is
returned once by ``create_token`` / ``mint_api_token`` and never kept, logged or put in an event.
``authenticate`` is the one lookup every bearer check goes through.
"""

import hashlib
import hmac
import logging
import secrets
from contextlib import contextmanager
from datetime import UTC, timedelta

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from .models import ApiToken, Setting, now_utc
from .service import _event

log = logging.getLogger("wgoctopus.api_tokens")

LEGACY_KEY = "api_token_hash"
PREFIX = "wgo_"
MAX_ACTIVE = 50
MAX_EXPIRY_DAYS = 3650
LAST_USED_INTERVAL = timedelta(seconds=60)
ENV_NAME = "env"


@contextmanager
def _tx(session_factory):
    """A committed transaction on any session factory (also plain callables that return a Session)."""
    session = session_factory()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()


class TokenError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _utc(value):
    return None if value is None else (value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC))


def status(row, now=None) -> str:
    if row.revoked_at is not None:
        return "revoked"
    expires = _utc(row.expires_at)
    return "expired" if expires is not None and expires <= (now or now_utc()) else "active"


def active_count(session, now=None) -> int:
    # expires_at is compared in Python for portability (SQLite returns naive datetimes)
    now = now or now_utc()
    rows = session.execute(select(ApiToken.expires_at).where(ApiToken.revoked_at.is_(None))).all()
    return sum(1 for (expires,) in rows if expires is None or _utc(expires) > now)


def has_tokens(env_token, session_factory) -> bool:
    if env_token:
        return True
    with session_factory() as session:
        return active_count(session) > 0


def _touch(session_factory, token_id, now):
    try:
        with _tx(session_factory) as session:
            session.execute(update(ApiToken).where(ApiToken.id == token_id).values(last_used_at=now))
    except Exception:  # never block authentication on a bookkeeping write
        log.debug("could not update API token last_used_at", exc_info=True)


def authenticate(presented, env_token, session_factory) -> str | None:
    """Name of the token that matches ``presented`` ("env" for the env token), else None."""
    if not presented:
        return None
    if env_token and hmac.compare_digest(presented.encode(), env_token.encode()):
        return ENV_NAME
    digest = hash_token(presented)
    now = now_utc()
    with _tx(session_factory) as session:
        row = session.scalar(select(ApiToken).where(ApiToken.token_hash == digest))
        if row is None or status(row, now) != "active":
            return None
        name, token_id, last = row.name, row.id, _utc(row.last_used_at)
    if last is None or now - last >= LAST_USED_INTERVAL:
        _touch(session_factory, token_id, now)
    return name


def verify_api_token(presented, env_token, session_factory) -> bool:
    return authenticate(presented, env_token, session_factory) is not None


def _name(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 64:
        raise TokenError("invalid")
    if value.strip().lower() == ENV_NAME:  # reserved for the synthetic env entry
        raise TokenError("conflict")
    return value.strip()


def create_token(session, name, actor, expires_in_days=None):
    """Create a token row in ``session`` (caller commits) and return (row, plaintext)."""
    name = _name(name)
    expires_at = None
    if expires_in_days is not None:
        if (isinstance(expires_in_days, bool) or not isinstance(expires_in_days, int)
                or not 1 <= expires_in_days <= MAX_EXPIRY_DAYS):
            raise TokenError("invalid")
        expires_at = now_utc() + timedelta(days=expires_in_days)
    if active_count(session) >= MAX_ACTIVE:
        raise TokenError("too_many_tokens")
    if session.scalar(select(ApiToken.id).where(ApiToken.name == name)) is not None:
        raise TokenError("conflict")
    secret = secrets.token_urlsafe(32)
    token = PREFIX + secret
    row = ApiToken(name=name, token_hash=hash_token(token), prefix=secret[:4], scope="full",
                   created_by=str(actor), expires_at=expires_at)
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        raise TokenError("conflict") from None
    _event(session, "api_token.created", row.name, {"id": row.id, "name": row.name, "by": str(actor)})
    return row, token


def revoke_token(session, token_id, actor, env_token=None, allow_no_auth=False):
    """Revoke one token (idempotent). Refuses the last active token unless something else keeps the API reachable."""
    row = session.get(ApiToken, token_id)
    if row is None:
        raise TokenError("not_found")
    if row.revoked_at is not None:
        return row
    if status(row) == "active" and not env_token and not allow_no_auth and active_count(session) <= 1:
        raise TokenError("last_token")
    row.revoked_at = now_utc()
    _event(session, "api_token.revoked", row.name, {"id": row.id, "name": row.name, "by": str(actor)})
    return row


def revoke_others(session, keep_id, actor) -> int:
    count = 0
    for row in session.scalars(select(ApiToken).where(ApiToken.revoked_at.is_(None), ApiToken.id != keep_id)):
        row.revoked_at = now_utc()
        _event(session, "api_token.revoked", row.name, {"id": row.id, "name": row.name, "by": str(actor)})
        count += 1
    return count


def token_json(row) -> dict:
    return {"id": row.id, "name": row.name, "prefix": row.prefix, "scope": row.scope, "source": "db",
            "locked": False, "revocable": True, "created_at": row.created_at, "created_by": row.created_by,
            "last_used_at": row.last_used_at, "expires_at": row.expires_at, "revoked_at": row.revoked_at,
            "status": status(row)}


def list_tokens(session, env_token=None) -> list[dict]:
    items = [token_json(r) for r in session.scalars(select(ApiToken).order_by(ApiToken.id))]
    if env_token:
        items.insert(0, {"id": None, "name": ENV_NAME, "source": "env", "locked": True, "revocable": False,
                         "status": "active", "prefix": None, "scope": "full", "created_at": None,
                         "created_by": None, "last_used_at": None, "expires_at": None, "revoked_at": None})
    return items


def mint_api_token(session_factory, name="cli", actor="system", expires_in_days=None) -> str:
    """Create a named token in its own transaction and return the plaintext once."""
    with _tx(session_factory) as session:
        return create_token(session, name, actor, expires_in_days)[1]


def adopt_legacy_hash(session_factory, crypto) -> bool:
    """Move a pre-8a.4 stored ``api_token_hash`` setting into a token named "migrated" (idempotent).

    Runs once the data key is loaded (the setting is an encrypted secret) and before the first request.
    """
    with _tx(session_factory) as session:
        row = session.get(Setting, LEGACY_KEY)
        if row is None:
            return False
        try:
            digest = crypto.decrypt(row.value["enc"]) if row.encrypted else row.value
        except (RuntimeError, KeyError, TypeError):
            log.warning("legacy api_token_hash could not be decrypted; it was left in place")
            return False
        digest = str(digest)
        if len(digest) == 64 and session.scalar(select(ApiToken.id).where(ApiToken.token_hash == digest)) is None:
            name = "migrated"
            if session.scalar(select(ApiToken.id).where(ApiToken.name == name)) is not None:
                name = f"migrated-{secrets.token_hex(2)}"
            session.add(ApiToken(name=name, token_hash=digest, prefix="????", scope="full",
                                 created_by="migration", created_at=now_utc()))
        session.delete(row)
        return True
