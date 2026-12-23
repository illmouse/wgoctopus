"""Settings registry: per-key specs and the env > file > database > default resolver.

Parsers and error messages are lifted verbatim from the former ``Settings.from_env``
so behaviour is unchanged for env-only deployments.
"""

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .config import Settings, parse_ignoreip

PREFIX = "WGOCTOPUS_"
SOURCES = ("env", "db", "bootstrap", "default")


@dataclass(frozen=True)
class StoredValue:
    """A value read from the settings table (secrets already decrypted)."""

    value: Any
    source: str = "db"


@dataclass(frozen=True)
class Spec:
    key: str
    type: str  # bool | int | float | str | enum | list | path
    default: Any = None
    parse: Callable[[str], Any] | None = None
    cls: str = "C"  # A env-only, B live, C restart, S secret
    group: str = "general"
    restart_required: bool = False
    secret: bool = False
    description: str = ""
    env: str | None = None
    file_env: str | None = None
    derive: Callable[[Any, dict], Any] | None = None
    in_settings: bool = True

    @property
    def env_name(self) -> str:
        return self.env or PREFIX + self.key.upper()


@dataclass(frozen=True)
class Resolved:
    value: Any  # configured value (for derived keys the raw "auto"/"true"/"false")
    source: str  # env | db | bootstrap | default
    locked: bool
    raw_from_file: bool = False
    effective: Any = None  # value that ends up in Settings (differs from value for derived keys)


@dataclass(frozen=True)
class Described:
    key: str
    type: str
    cls: str
    group: str
    restart_required: bool
    secret: bool
    description: str
    source: str
    locked: bool
    is_set: bool
    value: Any = None  # always None for secrets
    effective: Any = None  # always None for secrets
    spec: Spec | None = field(default=None, repr=False)


# ---- parsers (messages identical to the former from_env) ----

def _str(raw):
    return raw


def _str_or_none(raw):
    return raw or None


def _lower_bool(raw):
    return raw.lower() == "true"


def _float(raw):
    return float(raw)


def _int(raw):
    return int(raw)


def _enum(name, allowed, message=None, lower=False):
    def parse(raw):
        value = raw.lower() if lower else raw
        if value not in allowed:
            raise ValueError(message or f"{name} must be one of {', '.join(sorted(allowed))}")
        return value
    return parse


def _positive_int(env_name):
    def parse(raw):
        message = f"{env_name} must be a positive integer"
        try:
            value = int(raw)
        except ValueError as exc:
            raise ValueError(message) from exc
        if value < 1:
            raise ValueError(message)
        return value
    return parse


EVENTS_RETENTION_MAX_DAYS = 36500


def _events_retention_days(env_name):
    positive = _positive_int(env_name)

    def parse(raw):
        value = positive(raw)
        if value > EVENTS_RETENTION_MAX_DAYS:
            raise ValueError(f"{env_name} must be at most {EVENTS_RETENTION_MAX_DAYS} days")
        return value
    return parse


def _ssh_numeric(kind):
    def parse(raw):
        try:
            return kind(raw)
        except ValueError as exc:
            raise ValueError("WGOCTOPUS_SSH_KEEPALIVE_*/WATCHDOG_INTERVAL must be numeric") from exc
    return parse


def _key_id(raw):
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError("WGOCTOPUS_SSH_DEFAULT_KEY_ID must be a positive integer") from exc
    if value < 1:
        raise ValueError("WGOCTOPUS_SSH_DEFAULT_KEY_ID must be a positive integer")
    return value


def _chat_id(raw):
    chat_ids = [value.strip() for value in raw.split(",")]
    if not all(chat_ids):
        raise ValueError("WGOCTOPUS_TELEGRAM_CHAT_ID must contain non-empty chat IDs")
    return ",".join(chat_ids)


def _message_thread_id(raw):
    if not raw.strip():
        return None
    return _positive_int("WGOCTOPUS_TELEGRAM_MESSAGE_THREAD_ID")(raw)


def _alert_kinds(raw):
    kinds = tuple(k.strip() for k in raw.split(",") if k.strip()) or None
    from .alerts import RULES
    unknown = set(kinds or ()) - RULES.keys()
    if unknown:
        raise ValueError(f"unknown alert kinds: {', '.join(sorted(unknown))}")
    return kinds


def _pull_listen(raw):
    if raw and not re.fullmatch(r"(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}", raw):
        raise ValueError("WGOCTOPUS_PULL_LISTEN must be host:port")
    if raw and int(raw.rsplit(":", 1)[1]) > 65535:
        raise ValueError("WGOCTOPUS_PULL_LISTEN port must be <= 65535")
    return raw


def _role_map(raw):
    if raw:
        from .oidc import parse_role_map
        parse_role_map(raw)
    return raw


_AUTO = {"auto", "true", "false"}
_WEB_MSG = "invalid web authentication setting"


def _lower_enum(allowed, message):
    return _enum("", allowed, message, lower=True)


# ---- derived ("auto") values: computed on read from other resolved keys, never stored ----

def _derive_alerts(mode, ctx):
    if mode == "true" and not (ctx["telegram_token"] and ctx["telegram_chat_id"]):
        raise ValueError("WGOCTOPUS_ALERTS_ENABLED=true requires Telegram token and chat ID")
    return mode == "true" or (mode == "auto" and bool(ctx["telegram_token"] and ctx["telegram_chat_id"]))


def _derive_failover_buttons(mode, ctx):
    return mode == "true" or (mode == "auto" and ctx["alerts_enabled"])


def _derive_cookie_secure(mode, ctx):
    return mode != "false"


def _s(key, type, default=None, **kw):
    return Spec(key, type, default, **kw)


# Bounds enforced on writes (the former failover_settings CHECK constraints); env parsing is unchanged.
RANGES = {
    "failover_down_seconds": (1, 86400),
    "failover_proposal_ttl_seconds": (1, 604800),
    "failover_cooldown_seconds": (0, 86400),
    "failover_eval_interval": (1, 3600),
    "events_retention_days": (1, EVENTS_RETENTION_MAX_DAYS),
}

SPECS: tuple[Spec, ...] = (
    _s("transport", "enum", "ssh", parse=_enum("WGOCTOPUS_TRANSPORT", {"ssh", "direct"}, "WGOCTOPUS_TRANSPORT must be ssh or direct"),
       group="transport", restart_required=True, description="Node transport: ssh or direct."),
    _s("ssh_key_file", "path", group="ssh", restart_required=True, parse=_str, description="SSH private key file."),
    _s("ssh_key_passphrase_file", "path", group="ssh", restart_required=True, parse=_str,
       description="File with the SSH key passphrase."),
    _s("ssh_default_key_id", "int", None, parse=_key_id, cls="B", group="ssh",
       description="Id of the SSH key in the database used as the default management key."),
    _s("ssh_known_hosts", "path", group="ssh", restart_required=True, parse=_str, description="known_hosts file."),
    _s("ssh_tofu", "bool", False, parse=_lower_bool, group="ssh", restart_required=True,
       description="Trust host keys on first use."),
    _s("ssh_connect_timeout", "float", 15, parse=_float, group="ssh", restart_required=True),
    _s("agent_request_timeout", "float", 30, parse=_float, group="agent", restart_required=True),
    _s("reconcile_interval", "float", 30, parse=_float, group="reconcile", restart_required=True),
    _s("reconcile_observation_only", "bool", False, parse=_lower_bool, group="reconcile", restart_required=True),
    _s("health_interval", "float", 15, parse=_float, group="health", restart_required=True),
    _s("health_fail_threshold", "int", 3, parse=_int, group="health", restart_required=True),
    _s("reconcile_concurrency", "int", 4, parse=_int, group="reconcile", restart_required=True),
    _s("reconcile_max_backoff", "float", 300, parse=_float, group="reconcile", restart_required=True),
    _s("reconcile_blocked_recheck", "float", 300, parse=_float, group="reconcile", restart_required=True),
    _s("reconcile_node_timeout", "float", 120, parse=_float, group="reconcile", restart_required=True),
    _s("metrics_public", "bool", False, parse=_lower_bool, cls="B", group="metrics"),
    _s("scrape_enabled", "bool", True, parse=_lower_bool, cls="B", group="metrics"),
    _s("scrape_timeout", "float", 10, parse=_float, cls="B", group="metrics"),
    _s("probe_stale_seconds", "float", 180, parse=_float, cls="B", group="probes"),
    _s("probe_grace_seconds", "float", 60, parse=_float, cls="B", group="probes"),
    _s("telegram_token", "str", None, parse=_str, cls="S", group="telegram", secret=True,
       file_env="WGOCTOPUS_TELEGRAM_TOKEN_FILE", description="Telegram bot token."),
    _s("telegram_chat_id", "str", None, parse=_chat_id, cls="B", group="telegram", description="Telegram chat IDs."),
    _s("telegram_message_thread_id", "int", None, parse=_message_thread_id, cls="B", group="telegram",
       description="Optional Telegram topic ID."),
    _s("telegram_api_base", "str", "https://api.telegram.org", parse=_str, cls="B", group="telegram"),
    _s("alerts_enabled", "enum", "auto", parse=_enum("WGOCTOPUS_ALERTS_ENABLED", _AUTO,
       "WGOCTOPUS_ALERTS_ENABLED must be auto, true, or false", lower=True),
       cls="B", group="alerts", derive=_derive_alerts, description="Alerts: auto, true or false."),
    _s("alert_delay_seconds", "float", 60, parse=_float, cls="B", group="alerts"),
    _s("alert_max_per_minute", "int", 20, parse=_int, cls="B", group="alerts"),
    _s("alert_poll_seconds", "float", 5, parse=_float, cls="B", group="alerts"),
    _s("alert_kinds", "list", None, parse=_alert_kinds, cls="B", group="alerts"),
    _s("failover_mode", "enum", "confirm", parse=_enum("WGOCTOPUS_FAILOVER_MODE", {"off", "confirm", "auto"},
       "WGOCTOPUS_FAILOVER_MODE must be off, confirm, or auto"), cls="B", group="failover"),
    _s("failover_down_seconds", "float", 120, parse=_float, cls="B", group="failover"),
    _s("failover_proposal_ttl_seconds", "float", 900, parse=_float, cls="B", group="failover",
       env="WGOCTOPUS_FAILOVER_PROPOSAL_TTL"),
    _s("failover_cooldown_seconds", "float", 600, parse=_float, cls="B", group="failover",
       env="WGOCTOPUS_FAILOVER_COOLDOWN"),
    _s("failover_eval_interval", "float", 15, parse=_float, cls="B", group="failover"),
    _s("telegram_buttons", "enum", "auto", parse=_enum("WGOCTOPUS_TELEGRAM_BUTTONS", _AUTO,
       "WGOCTOPUS_TELEGRAM_BUTTONS must be auto, true, or false", lower=True),
       cls="B", group="telegram", derive=_derive_failover_buttons),
    _s("telegram_failover_buttons", "enum", "auto", parse=_enum("WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS", _AUTO,
       "WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS must be auto, true, or false", lower=True),
       cls="B", group="telegram", derive=_derive_failover_buttons),
    _s("telegram_poll_timeout", "int", 25, parse=_int, cls="B", group="telegram"),
    _s("pull_listen", "str", "", parse=_pull_listen, group="pull", restart_required=True),
    _s("pull_host_key_file", "path", group="pull", restart_required=True, parse=_str),
    _s("pull_login_timeout", "float", 20, parse=_float, group="pull", restart_required=True),
    _s("bootstrap_file", "path", None, parse=_str_or_none, cls="A", group="bootstrap"),
    _s("bootstrap_apply", "bool", True, cls="A", group="bootstrap",
       parse=lambda raw: _enum("", {"true", "false"}, "WGOCTOPUS_BOOTSTRAP_APPLY must be true or false", lower=True)(raw) == "true"),
    _s("agent_image", "str", "ghcr.io/illmouse/wgoctopus-agent:latest", parse=_str, group="agent", restart_required=True),
    _s("agent_delivery_mode", "enum", "pull", parse=_enum("WGOCTOPUS_AGENT_DELIVERY_MODE", {"pull", "push"},
       "WGOCTOPUS_AGENT_DELIVERY_MODE must be pull or push"), group="agent", restart_required=True),
    _s("agent_image_store_dir", "path", "./agent-images", parse=_str, group="agent", restart_required=True),
    _s("web_enabled", "bool", True, group="web", restart_required=True,
       parse=lambda raw: _lower_enum({"true", "false"}, _WEB_MSG)(raw) == "true"),
    _s("web_session_ttl", "int", 28800, parse=_int, group="web", restart_required=True),
    _s("web_session_idle", "int", 3600, parse=_int, group="web", restart_required=True),
    _s("web_cookie_secure", "enum", "auto", parse=_lower_enum(_AUTO, _WEB_MSG), group="web",
       restart_required=True, derive=_derive_cookie_secure),
    _s("web_admin_username", "str", "admin", parse=_str, group="web", restart_required=True),
    _s("web_admin_password", "str", None, parse=_str, cls="S", group="web", secret=True, restart_required=True,
       file_env="WGOCTOPUS_WEB_ADMIN_PASSWORD_FILE"),
    _s("oidc_issuer", "str", None, parse=_str_or_none, group="oidc", restart_required=True),
    _s("oidc_client_id", "str", None, parse=_str_or_none, group="oidc", restart_required=True),
    _s("oidc_client_secret", "str", None, parse=_str_or_none, cls="S", group="oidc", secret=True,
       restart_required=True, file_env="WGOCTOPUS_OIDC_CLIENT_SECRET_FILE"),
    _s("oidc_redirect_url", "str", None, parse=_str_or_none, group="oidc", restart_required=True),
    _s("oidc_scopes", "str", "openid profile email groups", parse=_str, group="oidc", restart_required=True),
    _s("oidc_groups_claim", "str", "groups", parse=_str, group="oidc", restart_required=True),
    _s("oidc_username_claim", "str", "preferred_username", parse=_str, group="oidc", restart_required=True),
    _s("oidc_role_map", "str", "", parse=_role_map, group="oidc", restart_required=True),
    _s("stats_retention_days", "int", 30, parse=_positive_int("WGOCTOPUS_STATS_RETENTION_DAYS"), cls="B", group="retention"),
    _s("revision_history_keep", "int", 50, parse=_positive_int("WGOCTOPUS_REVISION_HISTORY_KEEP"), cls="B", group="retention"),
    _s("events_retention_days", "int", 7, parse=_events_retention_days("WGOCTOPUS_EVENTS_RETENTION_DAYS"),
       cls="B", group="retention",
       description="Days to keep audit events before background pruning; metrics keep historical totals."),
    _s("ssh_keepalive_interval", "float", 15, parse=_ssh_numeric(float), group="ssh", restart_required=True),
    _s("ssh_keepalive_count", "int", 2, parse=_ssh_numeric(int), group="ssh", restart_required=True),
    _s("ssh_watchdog_interval", "float", 30, parse=_ssh_numeric(float), group="ssh", restart_required=True),
    _s("key_rotation_interval", "float", 86400, parse=_float, cls="B", group="ssh",
       description="Seconds between automatic per-node management SSH key rotations; 0 disables."),
    _s("fail2ban_ignoreip", "list", (), parse=parse_ignoreip, cls="B", group="security"),
    # Class A keys that are not (yet) Settings fields: env-only, needed before the database is open.
    _s("database_url", "str", "sqlite:///./wgoctopus.db", parse=_str, cls="A", group="bootstrap", in_settings=False,
       secret=True),  # the URL may embed a password
    _s("data_dir", "path", None, parse=_str, cls="A", group="bootstrap", in_settings=False),
    _s("master_key", "str", None, parse=_str, cls="A", group="bootstrap", secret=True, in_settings=False,
       file_env="WGOCTOPUS_MASTER_KEY_FILE"),
    _s("schema_path", "path", None, parse=_str, cls="A", group="bootstrap", in_settings=False),
    _s("migrations_path", "path", None, parse=_str, cls="A", group="bootstrap", in_settings=False),
    _s("alembic_config", "path", None, parse=_str, cls="A", group="bootstrap", in_settings=False),
    _s("auto_migrate", "bool", True, parse=_lower_bool, cls="A", group="bootstrap", in_settings=False),
    # Read before (or independently of) the database: API_HOST/API_PORT are needed to bind, the rest gate
    # app construction. The image default listen address 0.0.0.0:8080 comes from the Dockerfile env.
    _s("api_host", "str", "127.0.0.1", parse=_str, cls="A", group="bootstrap", in_settings=False),
    _s("api_port", "int", 8080, parse=_int, cls="A", group="bootstrap", in_settings=False),
    _s("api_docs", "bool", False, parse=_lower_bool, cls="A", group="bootstrap", in_settings=False),
    _s("api_allow_no_auth", "bool", False, parse=_lower_bool, cls="A", group="bootstrap", in_settings=False),
    _s("reconciler_enabled", "bool", True, parse=_lower_bool, cls="A", group="bootstrap", in_settings=False),
)

# Allowed values shown next to each control (min, max) for numbers; enum choices for selects.
LIMITS = {
    **RANGES,
    "ssh_connect_timeout": (1, None), "agent_request_timeout": (1, None), "reconcile_interval": (1, None),
    "health_interval": (1, None), "health_fail_threshold": (1, None), "reconcile_concurrency": (1, None),
    "reconcile_max_backoff": (1, None), "reconcile_blocked_recheck": (1, None), "reconcile_node_timeout": (1, None),
    "scrape_timeout": (1, None), "probe_stale_seconds": (1, None), "probe_grace_seconds": (0, None),
    "alert_delay_seconds": (0, None), "alert_max_per_minute": (1, None), "alert_poll_seconds": (1, None),
    "telegram_message_thread_id": (1, None), "telegram_poll_timeout": (1, 50), "pull_login_timeout": (1, None), "web_session_ttl": (60, None),
    "web_session_idle": (60, None), "stats_retention_days": (1, None), "revision_history_keep": (1, None),
    "ssh_keepalive_interval": (0, None), "ssh_keepalive_count": (1, None), "ssh_watchdog_interval": (0, None),
    "key_rotation_interval": (0, None), "ssh_default_key_id": (1, None), "api_port": (1, 65535),
}
CHOICES = {
    "transport": ("ssh", "direct"), "alerts_enabled": ("auto", "true", "false"),
    "telegram_buttons": ("auto", "true", "false"), "telegram_failover_buttons": ("auto", "true", "false"),
    "failover_mode": ("off", "confirm", "auto"), "agent_delivery_mode": ("pull", "push"),
    "web_cookie_secure": ("auto", "true", "false"),
}

# Read once at startup (constructor-captured or route-definition-time); a change applies after a restart.
_STARTUP_CAPTURED = frozenset({
    "telegram_token", "telegram_chat_id", "telegram_message_thread_id", "telegram_api_base", "telegram_poll_timeout",
    "alerts_enabled", "alert_delay_seconds", "alert_max_per_minute", "alert_poll_seconds", "alert_kinds",
    "telegram_buttons", "telegram_failover_buttons",  # AlertDispatcher / TelegramBot
})
# Read at use time through the live accessor; a change applies without a restart.
_LIVE = frozenset({
    "reconcile_interval", "health_interval", "health_fail_threshold", "reconcile_concurrency",
    "reconcile_max_backoff", "reconcile_blocked_recheck", "reconcile_node_timeout",
    # web gate (checked per request), sessions (ttl/idle per use), cookie flags and OIDC (provider rebuilt on change)
    "web_enabled", "web_session_ttl", "web_session_idle", "web_cookie_secure",
    "oidc_issuer", "oidc_client_id", "oidc_client_secret", "oidc_redirect_url", "oidc_scopes",
    "oidc_groups_claim", "oidc_username_claim", "oidc_role_map",
    "probe_stale_seconds", "probe_grace_seconds",  # ProbeStatusTracker reads them per evaluation
})
SPECS = tuple(replace(spec, restart_required=spec.key in _STARTUP_CAPTURED or (spec.restart_required and spec.key not in _LIVE))
              for spec in SPECS)

REGISTRY: dict[str, Spec] = {spec.key: spec for spec in SPECS}
CLASS_A_KEYS = frozenset(spec.key for spec in SPECS if spec.cls == "A")
SECRET_KEYS = frozenset(spec.key for spec in SPECS if spec.secret)


def to_raw(value) -> str:
    """Render a stored (JSON) value as the string form the env parsers accept."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ",".join(str(item) for item in value)
    return str(value)


def _read_file(name: str, path: str) -> str:
    try:
        return Path(path).read_text().strip()
    except OSError as exc:
        raise ValueError(f"cannot read {name}") from exc


def resolve(spec: Spec, env: Mapping[str, str], db_rows: Mapping[str, StoredValue] | None = None) -> Resolved:
    """Resolve one key: *_FILE (as before) / env var > database > default.

    A present-but-empty env var counts as set. A non-empty *_FILE wins over the plain
    variable, exactly as the former from_env did. Class A keys never consult the database.
    """
    raw_from_file = False
    raw = None
    source = "default"
    file_name = env.get(spec.file_env) if spec.file_env else None
    if file_name and not spec.in_settings:
        # not read here (the master key is handled by the keystore)
        return Resolved(None, "env", True, raw_from_file=True, effective=None)
    if file_name:
        raw = _read_file(spec.file_env, file_name)
        raw_from_file = True
        source = "env"
    elif spec.env_name in env:
        raw = env[spec.env_name]
        source = "env"
    elif spec.cls != "A" and db_rows and spec.key in db_rows:
        stored = db_rows[spec.key]
        raw = to_raw(stored.value)
        source = stored.source if stored.source in ("db", "bootstrap") else "db"
    if raw is None:
        value = spec.default
    else:
        value = spec.parse(raw) if spec.parse else raw
    return Resolved(value, source, locked=source == "env" or spec.cls == "A", raw_from_file=raw_from_file,
                    effective=value)


def _resolve_all(env, db_rows, only_settings=False) -> dict[str, Resolved]:
    resolved = {spec.key: resolve(spec, env, db_rows) for spec in SPECS if spec.in_settings or not only_settings}
    ctx = {key: item.value for key, item in resolved.items()}
    for spec in SPECS:
        if spec.derive:
            ctx[spec.key] = spec.derive(ctx[spec.key], ctx)
            item = resolved[spec.key]
            resolved[spec.key] = Resolved(item.value, item.source, item.locked, item.raw_from_file, ctx[spec.key])
    return resolved


def _cross_checks(values: dict) -> None:
    if values["ssh_keepalive_interval"] < 0 or values["ssh_watchdog_interval"] < 0 or values["ssh_keepalive_count"] < 1:
        raise ValueError("WGOCTOPUS_SSH_KEEPALIVE_INTERVAL/WATCHDOG_INTERVAL must be >= 0 and KEEPALIVE_COUNT >= 1")


def build_resolved(env: Mapping[str, str], db_rows: Mapping[str, StoredValue] | None = None):
    """One consistent pass: the Settings snapshot plus the per-key Resolved map it was built from."""
    resolved = _resolve_all(env, db_rows)
    values = {spec.key: resolved[spec.key].effective for spec in SPECS if spec.in_settings}
    _cross_checks(values)
    return Settings(**values), resolved


def build_settings(env: Mapping[str, str], db_rows: Mapping[str, StoredValue] | None = None) -> Settings:
    return build_resolved(env, db_rows)[0]


def describe(env: Mapping[str, str], db_rows: Mapping[str, StoredValue] | None = None) -> list[Described]:
    """Per-key view for the UI/API. Secrets expose only whether they are set."""
    resolved = _resolve_all(env, db_rows)
    result = []
    for spec in SPECS:
        item = resolved[spec.key]
        is_set = item.source != "default" or item.value is not None
        result.append(Described(
            key=spec.key, type=spec.type, cls=spec.cls, group=spec.group,
            restart_required=spec.restart_required, secret=spec.secret, description=spec.description,
            source=item.source, locked=item.locked, is_set=bool(is_set and item.value not in (None, "")),
            value=None if spec.secret else item.value, effective=None if spec.secret else item.effective,
            spec=spec))
    return result
