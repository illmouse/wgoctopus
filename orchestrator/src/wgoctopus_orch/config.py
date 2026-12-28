"""Environment-backed application settings."""

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path


class DatabaseURLInvalid(RuntimeError):
    """The database URL is not a supported file-backed SQLite URL."""


def validate_database_url(value: str) -> str:
    from sqlalchemy.engine import make_url

    try:
        parsed = make_url(value)
        valid = (parsed.drivername in ("sqlite", "sqlite+pysqlite")
                 and not parsed.query and "?" not in value
                 and parsed.username is None and parsed.password is None
                 and parsed.host is None and parsed.port is None
                 and parsed.database and parsed.database != ":memory:"
                 and not parsed.database.startswith("file:"))
    except Exception:
        valid = False
    if not valid:
        raise DatabaseURLInvalid(
            "Database URL must be a file-backed sqlite:/// or sqlite+pysqlite:/// URL without query parameters"
        ) from None
    return value


def database_url() -> str:
    return os.getenv("WGOCTOPUS_DATABASE_URL", "sqlite:///./wgoctopus.db")


def schema_path() -> Path:
    configured = os.getenv("WGOCTOPUS_SCHEMA_PATH")
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[3] / "schema" / "state.schema.json"


def parse_ignoreip(value):
    """Parse comma/whitespace separated IPs and CIDRs; return normalized, deduplicated strings."""
    result = []
    for item in re.split(r"[,\s]+", value or ""):
        if not item:
            continue
        try:
            normalized = str(ipaddress.ip_network(item, strict=False) if "/" in item else ipaddress.ip_address(item))
        except ValueError as exc:
            raise ValueError(f"WGOCTOPUS_FAIL2BAN_IGNOREIP contains an invalid IP or CIDR: {item!r}") from exc
        if normalized not in result:
            result.append(normalized)
    return tuple(result)


@dataclass(frozen=True)
class Settings:
    transport: str = "ssh"
    ssh_key_file: str | None = None
    ssh_key_passphrase_file: str | None = None
    ssh_known_hosts: str | None = None
    ssh_tofu: bool = False
    ssh_connect_timeout: float = 15
    agent_request_timeout: float = 30
    reconcile_interval: float = 30
    reconcile_observation_only: bool = False
    health_interval: float = 15
    health_fail_threshold: int = 3
    reconcile_concurrency: int = 4
    reconcile_max_backoff: float = 300
    reconcile_blocked_recheck: float = 300
    reconcile_node_timeout: float = 120
    metrics_public: bool = False
    scrape_enabled: bool = True
    scrape_timeout: float = 10
    probe_stale_seconds: float = 180
    probe_grace_seconds: float = 60
    telegram_token: str | None = field(default=None, repr=False)
    telegram_chat_id: str | None = None
    telegram_api_base: str = "https://api.telegram.org"
    alerts_enabled: bool = False
    alert_delay_seconds: float = 60
    alert_max_per_minute: int = 20
    alert_poll_seconds: float = 5
    alert_kinds: tuple[str, ...] | None = None
    failover_mode: str = "confirm"
    failover_down_seconds: float = 120
    failover_proposal_ttl_seconds: float = 900
    failover_cooldown_seconds: float = 600
    failover_eval_interval: float = 15
    telegram_buttons: bool = False
    telegram_failover_buttons: bool = False
    telegram_poll_timeout: int = 25
    pull_listen: str = ""
    pull_host_key_file: str | None = None
    pull_login_timeout: float = 20
    bootstrap_file: str | None = None
    bootstrap_apply: bool = True
    agent_image: str = "ghcr.io/illmouse/wgoctopus-agent:latest"
    agent_delivery_mode: str = "pull"
    agent_image_store_dir: str = "./agent-images"
    web_enabled: bool = True
    web_session_ttl: int = 28800
    web_session_idle: int = 3600
    web_cookie_secure: bool = True
    web_admin_username: str = "admin"
    web_admin_password: str | None = field(default=None, repr=False)
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = field(default=None, repr=False)
    oidc_redirect_url: str | None = None
    oidc_scopes: str = "openid profile email groups"
    oidc_groups_claim: str = "groups"
    oidc_username_claim: str = "preferred_username"
    oidc_role_map: str = ""
    stats_retention_days: int = 30
    revision_history_keep: int = 50
    events_retention_days: int = 7
    ssh_keepalive_interval: float = 15
    ssh_keepalive_count: int = 2
    ssh_watchdog_interval: float = 30
    key_rotation_interval: float = 86400
    fail2ban_ignoreip: tuple[str, ...] = ()
    ssh_default_key_id: int | None = None
    telegram_message_thread_id: int | None = None

    @property
    def oidc_enabled(self):
        return bool(self.oidc_issuer and self.oidc_client_id and self.oidc_redirect_url and self.oidc_role_map)

    @property
    def telegram_buttons_enabled(self):
        return self.telegram_buttons and self.alerts_enabled

    @classmethod
    def from_env(cls):
        from .settings_registry import build_settings
        return build_settings(os.environ, {})
