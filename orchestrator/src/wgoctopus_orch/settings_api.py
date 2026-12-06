"""Settings API/UI logic shared by the REST routes and the web page: view items, guarded writes.

Secret values are never put in an item; they only report ``set``. Class A (env-only) keys are listed
read-only. Writes go through ``LiveSettings`` (history, value-free ``settings.changed`` event, live swap).
"""

from . import settings_store
from .settings_live import LiveSettings
from .settings_registry import CHOICES, LIMITS, REGISTRY, Described

SCALARS = (str, int, float, bool, list)


class SettingError(Exception):
    def __init__(self, code, status, message=None):
        super().__init__(code)
        self.code, self.status, self.message = code, status, message


def _plain(value):
    return list(value) if isinstance(value, tuple) else value


def _choices(key):
    if key == "alert_kinds":
        from .alerts import RULES
        return sorted(RULES)
    return list(CHOICES[key]) if key in CHOICES else None


def _unit(key):
    if key.endswith("_days"):
        return "days"
    if key.endswith(("_seconds", "_interval", "_timeout", "_backoff", "_recheck", "_ttl", "_idle")):
        return "seconds"
    return None


def item(d: Described, live: LiveSettings, stored: frozenset) -> dict:
    resolved = live.get(d.key)
    source = "file-env" if d.source == "env" and resolved.raw_from_file else d.source
    out = {"key": d.key, "group": d.group, "type": d.type, "source": source, "locked": d.locked,
           "restart_required": d.restart_required, "secret": d.secret, "description": d.description,
           "editable": d.cls != "A" and not d.locked,
           "db_value_shadowed": d.cls != "A" and d.source == "env" and d.key in stored}
    low, high = LIMITS.get(d.key, (None, None))
    default = d.spec.default if d.spec and not d.secret else None
    out.update(choices=_choices(d.key), min=low, max=high, unit=_unit(d.key),
               default=_plain(default) if default not in (None, ()) else None)
    if d.secret:
        out["set"] = d.is_set
    else:
        out["value"] = _plain(d.value)
    return out


def list_items(live: LiveSettings) -> list[dict]:
    stored = live.stored_keys()
    return [item(d, live, stored) for d in live.describe()]


def get_item(live: LiveSettings, key: str) -> dict:
    for entry in list_items(live):
        if entry["key"] == key:
            return entry
    raise SettingError("not_found", 404)


def _lockout(key, parsed, has_access):
    # web_enabled=false removes the UI; without any API token (or no-auth mode) nothing would be left.
    if key == "web_enabled" and parsed is False and not has_access():
        raise SettingError("would_lock_out", 409)


def _run(action):
    try:
        return action()
    except settings_store.Locked:
        raise SettingError("locked_by_env", 409) from None
    except settings_store.NotEditable:
        raise SettingError("not_editable", 422) from None
    except ValueError as exc:  # validation, a rejected combination, or an unknown key
        raise SettingError("invalid", 422, str(exc)) from None


def _known(key):
    if key not in REGISTRY:
        raise SettingError("unknown_key", 422)


def check(key: str, value, has_access) -> None:
    """Validate a value without storing it."""
    _known(key)
    if not isinstance(value, SCALARS) or (isinstance(value, list) and not all(isinstance(v, (str, int)) for v in value)):
        raise SettingError("invalid", 422, "value must be a string, number, boolean or list")
    if REGISTRY[key].cls != "A":
        _lockout(key, _run(lambda: settings_store.validate_value(key, value)), has_access)


def write(live: LiveSettings, key: str, value, actor: str, has_access) -> dict:
    """Validate and store a value. ``has_access()`` says whether an API token (or no-auth mode) exists."""
    check(key, value, has_access)
    _run(lambda: live.write(key, value, str(actor)))
    return get_item(live, key)


def revert(live: LiveSettings, key: str, actor: str) -> dict:
    """Remove the stored value so the key falls back to its default (always safe: defaults keep access)."""
    _known(key)
    _run(lambda: live.delete(key, str(actor)))
    return get_item(live, key)
