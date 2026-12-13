"""Database storage for settings: rows, encrypted secrets, history and the settings.changed event.

Functions never commit; the caller owns the transaction, so the row, the history entry and
the event are written atomically.
"""

import os
from collections.abc import Mapping

from sqlalchemy import delete, select

from .crypto import Crypto
from .models import Setting, SettingHistory, now_utc
from .service import _event
from .settings_registry import RANGES, REGISTRY, Spec, StoredValue, to_raw

HISTORY_KEEP = 500


class Locked(Exception):
    """The key is supplied by the environment and cannot be changed in the database."""

    def __init__(self, source="env"):
        super().__init__(f"setting is locked by {source}")
        self.source = source


class NotEditable(ValueError):
    """Class A (env-only) keys are never stored in the database."""


def _spec(spec_or_key) -> Spec:
    if isinstance(spec_or_key, Spec):
        return spec_or_key
    try:
        return REGISTRY[spec_or_key]
    except KeyError:
        raise ValueError(f"unknown setting: {spec_or_key}") from None


def _env_locked(spec: Spec, env: Mapping) -> bool:
    return spec.env_name in env or bool(spec.file_env and env.get(spec.file_env))


def _json_value(value):
    return list(value) if isinstance(value, tuple) else value


def load_all(session, crypto: Crypto | None = None) -> dict[str, StoredValue]:
    """All stored settings. Secret rows are decrypted; without a Crypto they are skipped."""
    result = {}
    for row in session.scalars(select(Setting)):
        if row.encrypted:
            if crypto is None:
                continue
            result[row.key] = StoredValue(crypto.decrypt(row.value["enc"]), row.source)
        else:
            result[row.key] = StoredValue(row.value, row.source)
    return result


def _validate(spec: Spec, value):
    if value is None:
        raise ValueError(f"{spec.key} requires a value; use delete_value to reset it")
    raw = to_raw(value)
    parsed = spec.parse(raw) if spec.parse else raw
    if spec.key == "telegram_message_thread_id" and parsed is None:
        return ""
    bounds = RANGES.get(spec.key)
    if bounds and not bounds[0] <= parsed <= bounds[1]:
        raise ValueError(f"{spec.key} must be between {bounds[0]} and {bounds[1]}")
    if spec.secret and not raw:
        raise ValueError(f"{spec.key} must not be empty")
    return _json_value(raw if spec.secret else parsed)


def validate_value(spec_or_key, value):
    """Validate ``value`` for a key exactly as set_value would, without storing it."""
    return _validate(_spec(spec_or_key), value)


def _trim_history(session, key):
    ids = session.scalars(select(SettingHistory.id).where(SettingHistory.key == key)
                          .order_by(SettingHistory.id.desc()).offset(HISTORY_KEEP)).all()
    if ids:
        session.execute(delete(SettingHistory).where(SettingHistory.id.in_(ids)))


def _record(session, spec, old, new, actor, source):
    if spec.secret:
        history = {"old_value": None, "new_value": None}
        data = {"key": spec.key, "actor": actor, "changed": True}
    else:
        history = {"old_value": old, "new_value": new}
        data = {"key": spec.key, "actor": actor}  # values live only in settings_history, never in events
    session.add(SettingHistory(ts=now_utc(), key=spec.key, changed=True, source=source, actor=actor, **history))
    session.flush()
    _trim_history(session, spec.key)
    _event(session, "settings.changed", spec.key, data)


def set_value(session, spec_or_key, value, actor, source="db", crypto: Crypto | None = None,
              env: Mapping | None = None):
    """Validate and store ``value``. Raises Locked, NotEditable or ValueError."""
    spec = _spec(spec_or_key)
    if spec.cls == "A":
        raise NotEditable(f"{spec.key} is configured through the environment only")
    if _env_locked(spec, os.environ if env is None else env):
        raise Locked("env")
    stored = _validate(spec, value)
    row = session.get(Setting, spec.key)
    old = None
    if row is not None and not row.encrypted:
        old = row.value
    if spec.secret:
        if crypto is None:
            raise ValueError("a Crypto is required to store secrets")
        payload, encrypted = {"enc": crypto.encrypt(stored)}, True
    else:
        payload, encrypted = stored, False
    if row is None:
        session.add(Setting(key=spec.key, value=payload, encrypted=encrypted, source=source,
                            updated_at=now_utc(), updated_by=actor))
    else:
        row.value, row.encrypted, row.source = payload, encrypted, source
        row.updated_at, row.updated_by = now_utc(), actor
    session.flush()
    _record(session, spec, old, None if spec.secret else stored, actor, source)
    return stored if not spec.secret else None


def delete_value(session, spec_or_key, actor, source="db", env: Mapping | None = None) -> bool:
    """Reset a key to its default by removing its row. Returns False when nothing was stored."""
    spec = _spec(spec_or_key)
    if spec.cls == "A":
        raise NotEditable(f"{spec.key} is configured through the environment only")
    if _env_locked(spec, os.environ if env is None else env):
        raise Locked("env")
    row = session.get(Setting, spec.key)
    if row is None:
        return False
    old = None if row.encrypted else row.value
    session.delete(row)
    session.flush()
    _record(session, spec, old, None, actor, source)
    return True
