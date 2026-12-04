"""Golden equivalence: the registry-built Settings must equal the former Settings.from_env."""
import os
import re
from pathlib import Path

import pytest

from wgoctopus_orch.config import Settings, parse_ignoreip


def old_from_env():
    cls = Settings
    transport = os.getenv("WGOCTOPUS_TRANSPORT", "ssh")
    if transport not in {"ssh", "direct"}:
        raise ValueError("WGOCTOPUS_TRANSPORT must be ssh or direct")
    token = os.getenv("WGOCTOPUS_TELEGRAM_TOKEN")
    token_file = os.getenv("WGOCTOPUS_TELEGRAM_TOKEN_FILE")
    if token_file:
        try:
            token = Path(token_file).read_text().strip()
        except OSError as exc:
            raise ValueError("cannot read WGOCTOPUS_TELEGRAM_TOKEN_FILE") from exc
    chat_id = os.getenv("WGOCTOPUS_TELEGRAM_CHAT_ID")
    if chat_id is not None:
        chat_ids = [value.strip() for value in chat_id.split(",")]
        if not all(chat_ids):
            raise ValueError("WGOCTOPUS_TELEGRAM_CHAT_ID must contain non-empty chat IDs")
        chat_id = ",".join(chat_ids)
    alerts = os.getenv("WGOCTOPUS_ALERTS_ENABLED", "auto").lower()
    if alerts not in {"auto", "true", "false"}:
        raise ValueError("WGOCTOPUS_ALERTS_ENABLED must be auto, true, or false")
    if alerts == "true" and not (token and chat_id):
        raise ValueError("WGOCTOPUS_ALERTS_ENABLED=true requires Telegram token and chat ID")
    failover_mode = os.getenv("WGOCTOPUS_FAILOVER_MODE", "confirm")
    if failover_mode not in {"off", "confirm", "auto"}:
        raise ValueError("WGOCTOPUS_FAILOVER_MODE must be off, confirm, or auto")
    try:
        stats_retention_days = int(os.getenv("WGOCTOPUS_STATS_RETENTION_DAYS", "30"))
    except ValueError as exc:
        raise ValueError("WGOCTOPUS_STATS_RETENTION_DAYS must be a positive integer") from exc
    if stats_retention_days < 1:
        raise ValueError("WGOCTOPUS_STATS_RETENTION_DAYS must be a positive integer")
    try:
        revision_history_keep = int(os.getenv("WGOCTOPUS_REVISION_HISTORY_KEEP", "50"))
    except ValueError as exc:
        raise ValueError("WGOCTOPUS_REVISION_HISTORY_KEEP must be a positive integer") from exc
    if revision_history_keep < 1:
        raise ValueError("WGOCTOPUS_REVISION_HISTORY_KEEP must be a positive integer")
    try:
        ssh_keepalive_interval = float(os.getenv("WGOCTOPUS_SSH_KEEPALIVE_INTERVAL", "15"))
        ssh_keepalive_count = int(os.getenv("WGOCTOPUS_SSH_KEEPALIVE_COUNT", "2"))
        ssh_watchdog_interval = float(os.getenv("WGOCTOPUS_SSH_WATCHDOG_INTERVAL", "30"))
    except ValueError as exc:
        raise ValueError("WGOCTOPUS_SSH_KEEPALIVE_*/WATCHDOG_INTERVAL must be numeric") from exc
    if ssh_keepalive_interval < 0 or ssh_watchdog_interval < 0 or ssh_keepalive_count < 1:
        raise ValueError("WGOCTOPUS_SSH_KEEPALIVE_INTERVAL/WATCHDOG_INTERVAL must be >= 0 and KEEPALIVE_COUNT >= 1")
    kinds_text = os.getenv("WGOCTOPUS_ALERT_KINDS", "")
    kinds = tuple(k.strip() for k in kinds_text.split(",") if k.strip()) or None
    from wgoctopus_orch.alerts import RULES
    unknown = set(kinds or ()) - RULES.keys()
    if unknown:
        raise ValueError(f"unknown alert kinds: {', '.join(sorted(unknown))}")
    allowed_text = os.getenv("WGOCTOPUS_TELEGRAM_ALLOWED_USER_IDS", "")
    try:
        allowed_ids = tuple(int(value.strip()) for value in allowed_text.split(",") if value.strip())
    except ValueError as exc:
        raise ValueError("WGOCTOPUS_TELEGRAM_ALLOWED_USER_IDS must be comma-separated integers") from exc
    buttons = os.getenv("WGOCTOPUS_TELEGRAM_BUTTONS", "auto").lower()
    if buttons not in {"auto", "true", "false"}:
        raise ValueError("WGOCTOPUS_TELEGRAM_BUTTONS must be auto, true, or false")
    alerts_enabled = alerts == "true" or (alerts == "auto" and bool(token and chat_id))
    failover_buttons = os.getenv("WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS", "auto").lower()
    if failover_buttons not in {"auto", "true", "false"}:
        raise ValueError("WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS must be auto, true, or false")
    if buttons == "true" and not allowed_ids:
        raise ValueError("WGOCTOPUS_TELEGRAM_BUTTONS=true requires allowed user IDs")
    poll_timeout = int(os.getenv("WGOCTOPUS_TELEGRAM_POLL_TIMEOUT", "25"))
    settings = cls(transport, os.getenv("WGOCTOPUS_SSH_KEY_FILE"),
               os.getenv("WGOCTOPUS_SSH_KEY_PASSPHRASE_FILE"),
               os.getenv("WGOCTOPUS_SSH_KNOWN_HOSTS"),
               os.getenv("WGOCTOPUS_SSH_TOFU", "false").lower() == "true",
               float(os.getenv("WGOCTOPUS_SSH_CONNECT_TIMEOUT", "15")),
                 float(os.getenv("WGOCTOPUS_AGENT_REQUEST_TIMEOUT", "30")),
                 float(os.getenv("WGOCTOPUS_RECONCILE_INTERVAL", "30")),
                 float(os.getenv("WGOCTOPUS_HEALTH_INTERVAL", "15")),
                 int(os.getenv("WGOCTOPUS_HEALTH_FAIL_THRESHOLD", "3")),
                 int(os.getenv("WGOCTOPUS_RECONCILE_CONCURRENCY", "4")),
                float(os.getenv("WGOCTOPUS_RECONCILE_MAX_BACKOFF", "300")),
                float(os.getenv("WGOCTOPUS_RECONCILE_BLOCKED_RECHECK", "300")),
                float(os.getenv("WGOCTOPUS_RECONCILE_NODE_TIMEOUT", "120")),
               os.getenv("WGOCTOPUS_METRICS_PUBLIC", "false").lower() == "true",
               os.getenv("WGOCTOPUS_SCRAPE_ENABLED", "true").lower() == "true",
               float(os.getenv("WGOCTOPUS_SCRAPE_TIMEOUT", "10")),
               float(os.getenv("WGOCTOPUS_PROBE_STALE_SECONDS", "180")),
               float(os.getenv("WGOCTOPUS_PROBE_GRACE_SECONDS", "60")), token, chat_id,
               os.getenv("WGOCTOPUS_TELEGRAM_API_BASE", "https://api.telegram.org"),
                alerts_enabled,
               float(os.getenv("WGOCTOPUS_ALERT_DELAY_SECONDS", "60")),
               int(os.getenv("WGOCTOPUS_ALERT_MAX_PER_MINUTE", "20")),
               float(os.getenv("WGOCTOPUS_ALERT_POLL_SECONDS", "5")), kinds,
               failover_mode,
               float(os.getenv("WGOCTOPUS_FAILOVER_DOWN_SECONDS", "120")),
               float(os.getenv("WGOCTOPUS_FAILOVER_PROPOSAL_TTL", "900")),
               float(os.getenv("WGOCTOPUS_FAILOVER_COOLDOWN", "600")),
                float(os.getenv("WGOCTOPUS_FAILOVER_EVAL_INTERVAL", "15")),
                 buttons == "true" or (buttons == "auto" and alerts_enabled and bool(allowed_ids)),
                 failover_buttons == "true" or (failover_buttons == "auto" and alerts_enabled),
                 allowed_ids, poll_timeout)
    pull_listen = os.getenv("WGOCTOPUS_PULL_LISTEN", "")
    if pull_listen and not re.fullmatch(r"(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}", pull_listen):
        raise ValueError("WGOCTOPUS_PULL_LISTEN must be host:port")
    if pull_listen and int(pull_listen.rsplit(":", 1)[1]) > 65535:
        raise ValueError("WGOCTOPUS_PULL_LISTEN port must be <= 65535")
    bootstrap_apply = os.getenv("WGOCTOPUS_BOOTSTRAP_APPLY", "true").lower()
    if bootstrap_apply not in {"true", "false"}:
        raise ValueError("WGOCTOPUS_BOOTSTRAP_APPLY must be true or false")
    web_enabled = os.getenv("WGOCTOPUS_WEB_ENABLED", "true").lower()
    secure = os.getenv("WGOCTOPUS_WEB_COOKIE_SECURE", "auto").lower()
    if web_enabled not in {"true", "false"} or secure not in {"auto", "true", "false"}:
        raise ValueError("invalid web authentication setting")
    delivery_mode = os.getenv("WGOCTOPUS_AGENT_DELIVERY_MODE", "pull")
    if delivery_mode not in {"pull", "push"}:
        raise ValueError("WGOCTOPUS_AGENT_DELIVERY_MODE must be pull or push")
    web_password = os.getenv("WGOCTOPUS_WEB_ADMIN_PASSWORD")
    password_file = os.getenv("WGOCTOPUS_WEB_ADMIN_PASSWORD_FILE")
    if password_file:
        try:
            web_password = Path(password_file).read_text().strip()
        except OSError as exc:
            raise ValueError("cannot read WGOCTOPUS_WEB_ADMIN_PASSWORD_FILE") from exc
    oidc_secret = os.getenv("WGOCTOPUS_OIDC_CLIENT_SECRET")
    oidc_secret_file = os.getenv("WGOCTOPUS_OIDC_CLIENT_SECRET_FILE")
    if oidc_secret_file:
        try:
            oidc_secret = Path(oidc_secret_file).read_text().strip()
        except OSError as exc:
            raise ValueError("cannot read WGOCTOPUS_OIDC_CLIENT_SECRET_FILE") from exc
    oidc_role_map = os.getenv("WGOCTOPUS_OIDC_ROLE_MAP", "")
    if oidc_role_map:
        from wgoctopus_orch.oidc import parse_role_map
        parse_role_map(oidc_role_map)
    return cls(**{**settings.__dict__, "pull_listen": pull_listen,
                  "pull_host_key_file": os.getenv("WGOCTOPUS_PULL_HOST_KEY_FILE"),
                  "pull_login_timeout": float(os.getenv("WGOCTOPUS_PULL_LOGIN_TIMEOUT", "20")),
                  "bootstrap_file": os.getenv("WGOCTOPUS_BOOTSTRAP_FILE") or None,
                  "bootstrap_apply": bootstrap_apply == "true",
                  "agent_image": os.getenv("WGOCTOPUS_AGENT_IMAGE", "ghcr.io/illmouse/wgoctopus-agent:latest"),
                  "agent_delivery_mode": delivery_mode,
                  "agent_image_store_dir": os.getenv("WGOCTOPUS_AGENT_IMAGE_STORE_DIR", "./agent-images"),
                  "web_enabled": web_enabled == "true",
                  "web_session_ttl": int(os.getenv("WGOCTOPUS_WEB_SESSION_TTL", "28800")),
                  "web_session_idle": int(os.getenv("WGOCTOPUS_WEB_SESSION_IDLE", "3600")),
                  "web_cookie_secure": secure != "false",
                  "web_admin_username": os.getenv("WGOCTOPUS_WEB_ADMIN_USERNAME", "admin"),
                  "web_admin_password": web_password,
                  "oidc_issuer": os.getenv("WGOCTOPUS_OIDC_ISSUER") or None,
                  "oidc_client_id": os.getenv("WGOCTOPUS_OIDC_CLIENT_ID") or None,
                  "oidc_client_secret": oidc_secret or None,
                  "oidc_redirect_url": os.getenv("WGOCTOPUS_OIDC_REDIRECT_URL") or None,
                  "oidc_scopes": os.getenv("WGOCTOPUS_OIDC_SCOPES", "openid profile email groups"),
                  "oidc_groups_claim": os.getenv("WGOCTOPUS_OIDC_GROUPS_CLAIM", "groups"),
                  "oidc_username_claim": os.getenv("WGOCTOPUS_OIDC_USERNAME_CLAIM", "preferred_username"),
                  "oidc_role_map": oidc_role_map,
                  "stats_retention_days": stats_retention_days,
                  "revision_history_keep": revision_history_keep,
                  "ssh_keepalive_interval": ssh_keepalive_interval,
                  "ssh_keepalive_count": ssh_keepalive_count,
                  "ssh_watchdog_interval": ssh_watchdog_interval,
                  "fail2ban_ignoreip": parse_ignoreip(os.getenv("WGOCTOPUS_FAIL2BAN_IGNOREIP", ""))})


# ---------------------------------------------------------------- tests

from wgoctopus_orch.settings_registry import build_settings


def _run_old(monkeypatch, env):
    for key in list(os.environ):
        if key.startswith("WGOCTOPUS_"):
            monkeypatch.delenv(key)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    try:
        return old_from_env()
    except Exception as exc:  # noqa: BLE001
        return exc


def _run_new(env):
    try:
        return build_settings(env, {})
    except Exception as exc:  # noqa: BLE001
        return exc


def _matrix(tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("  from-file\n")
    empty = tmp_path / "empty"
    empty.write_text("\n")
    missing = str(tmp_path / "missing")
    many = {
        "WGOCTOPUS_TRANSPORT": "direct", "WGOCTOPUS_SSH_KEY_FILE": "/k", "WGOCTOPUS_SSH_KEY_PASSPHRASE_FILE": "/p",
        "WGOCTOPUS_SSH_KNOWN_HOSTS": "/kh", "WGOCTOPUS_SSH_TOFU": "TRUE", "WGOCTOPUS_SSH_CONNECT_TIMEOUT": "7.5",
        "WGOCTOPUS_AGENT_REQUEST_TIMEOUT": "9", "WGOCTOPUS_RECONCILE_INTERVAL": "11", "WGOCTOPUS_HEALTH_INTERVAL": "3",
        "WGOCTOPUS_HEALTH_FAIL_THRESHOLD": "5", "WGOCTOPUS_RECONCILE_CONCURRENCY": "8",
        "WGOCTOPUS_RECONCILE_MAX_BACKOFF": "1", "WGOCTOPUS_RECONCILE_BLOCKED_RECHECK": "2",
        "WGOCTOPUS_RECONCILE_NODE_TIMEOUT": "3", "WGOCTOPUS_METRICS_PUBLIC": "true", "WGOCTOPUS_SCRAPE_ENABLED": "no",
        "WGOCTOPUS_SCRAPE_TIMEOUT": "4", "WGOCTOPUS_PROBE_STALE_SECONDS": "5", "WGOCTOPUS_PROBE_GRACE_SECONDS": "6",
        "WGOCTOPUS_TELEGRAM_TOKEN": "tok", "WGOCTOPUS_TELEGRAM_CHAT_ID": " 1 , 2 ",
        "WGOCTOPUS_TELEGRAM_API_BASE": "http://x", "WGOCTOPUS_ALERTS_ENABLED": "TRUE",
        "WGOCTOPUS_ALERT_DELAY_SECONDS": "1", "WGOCTOPUS_ALERT_MAX_PER_MINUTE": "2", "WGOCTOPUS_ALERT_POLL_SECONDS": "3",
        "WGOCTOPUS_ALERT_KINDS": "node.unreachable, node.recovered", "WGOCTOPUS_FAILOVER_MODE": "auto",
        "WGOCTOPUS_FAILOVER_DOWN_SECONDS": "11", "WGOCTOPUS_FAILOVER_PROPOSAL_TTL": "22",
        "WGOCTOPUS_FAILOVER_COOLDOWN": "33", "WGOCTOPUS_FAILOVER_EVAL_INTERVAL": "44",
        "WGOCTOPUS_TELEGRAM_BUTTONS": "true", "WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS": "False",
        "WGOCTOPUS_TELEGRAM_ALLOWED_USER_IDS": "5, 6", "WGOCTOPUS_TELEGRAM_POLL_TIMEOUT": "9",
        "WGOCTOPUS_PULL_LISTEN": "0.0.0.0:2222", "WGOCTOPUS_PULL_HOST_KEY_FILE": "/hk", "WGOCTOPUS_PULL_LOGIN_TIMEOUT": "2",
        "WGOCTOPUS_BOOTSTRAP_FILE": "/b.yaml", "WGOCTOPUS_BOOTSTRAP_APPLY": "FALSE", "WGOCTOPUS_AGENT_IMAGE": "img",
        "WGOCTOPUS_AGENT_DELIVERY_MODE": "push", "WGOCTOPUS_AGENT_IMAGE_STORE_DIR": "/store",
        "WGOCTOPUS_WEB_ENABLED": "false", "WGOCTOPUS_WEB_SESSION_TTL": "10", "WGOCTOPUS_WEB_SESSION_IDLE": "20",
        "WGOCTOPUS_WEB_COOKIE_SECURE": "false", "WGOCTOPUS_WEB_ADMIN_USERNAME": "root",
        "WGOCTOPUS_WEB_ADMIN_PASSWORD": "pw", "WGOCTOPUS_OIDC_ISSUER": "https://i", "WGOCTOPUS_OIDC_CLIENT_ID": "cid",
        "WGOCTOPUS_OIDC_CLIENT_SECRET": "cs", "WGOCTOPUS_OIDC_REDIRECT_URL": "https://r", "WGOCTOPUS_OIDC_SCOPES": "openid",
        "WGOCTOPUS_OIDC_GROUPS_CLAIM": "g", "WGOCTOPUS_OIDC_USERNAME_CLAIM": "u", "WGOCTOPUS_OIDC_ROLE_MAP": "admins=admin",
        "WGOCTOPUS_STATS_RETENTION_DAYS": "9", "WGOCTOPUS_REVISION_HISTORY_KEEP": "8",
        "WGOCTOPUS_SSH_KEEPALIVE_INTERVAL": "1", "WGOCTOPUS_SSH_KEEPALIVE_COUNT": "3",
        "WGOCTOPUS_SSH_WATCHDOG_INTERVAL": "4", "WGOCTOPUS_FAIL2BAN_IGNOREIP": "10.0.0.1, 10.0.0.0/24 10.0.0.1",
    }
    cases = [{}, many]
    for key in many:
        cases.append({key: ""})
        cases.append({key: "bogus"})
        cases.append(many | {key: ""})
        cases.append(many | {key: "bogus"})
    cases += [
        {"WGOCTOPUS_ALERTS_ENABLED": "auto", "WGOCTOPUS_TELEGRAM_TOKEN": "t", "WGOCTOPUS_TELEGRAM_CHAT_ID": "1"},
        {"WGOCTOPUS_ALERTS_ENABLED": "true"},
        {"WGOCTOPUS_ALERTS_ENABLED": "false", "WGOCTOPUS_TELEGRAM_TOKEN": "t", "WGOCTOPUS_TELEGRAM_CHAT_ID": "1"},
        {"WGOCTOPUS_TELEGRAM_TOKEN": "t", "WGOCTOPUS_TELEGRAM_CHAT_ID": "1", "WGOCTOPUS_TELEGRAM_ALLOWED_USER_IDS": "1"},
        {"WGOCTOPUS_TELEGRAM_TOKEN": "t", "WGOCTOPUS_TELEGRAM_CHAT_ID": "1", "WGOCTOPUS_TELEGRAM_BUTTONS": "false",
         "WGOCTOPUS_TELEGRAM_ALLOWED_USER_IDS": "1"},
        {"WGOCTOPUS_TELEGRAM_BUTTONS": "true"},
        {"WGOCTOPUS_TELEGRAM_TOKEN": "t", "WGOCTOPUS_TELEGRAM_CHAT_ID": "1", "WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS": "true"},
        {"WGOCTOPUS_TELEGRAM_TOKEN": "t", "WGOCTOPUS_TELEGRAM_CHAT_ID": "1,,2"},
        {"WGOCTOPUS_WEB_COOKIE_SECURE": "AUTO"}, {"WGOCTOPUS_WEB_COOKIE_SECURE": "FALSE"},
        {"WGOCTOPUS_WEB_ENABLED": "maybe"}, {"WGOCTOPUS_WEB_COOKIE_SECURE": "maybe"},
        {"WGOCTOPUS_PULL_LISTEN": "[::1]:2222"}, {"WGOCTOPUS_PULL_LISTEN": "host:99999"}, {"WGOCTOPUS_PULL_LISTEN": "nohost"},
        {"WGOCTOPUS_FAIL2BAN_IGNOREIP": "2001:db8::/32,1.2.3.4"}, {"WGOCTOPUS_FAIL2BAN_IGNOREIP": "1.2.3.4,nope"},
        {"WGOCTOPUS_SSH_KEEPALIVE_INTERVAL": "-1"}, {"WGOCTOPUS_SSH_KEEPALIVE_COUNT": "0"},
        {"WGOCTOPUS_SSH_WATCHDOG_INTERVAL": "-5"}, {"WGOCTOPUS_STATS_RETENTION_DAYS": "0"},
        {"WGOCTOPUS_REVISION_HISTORY_KEEP": "-1"}, {"WGOCTOPUS_ALERT_KINDS": "nope"},
        {"WGOCTOPUS_TELEGRAM_ALLOWED_USER_IDS": "a,b"}, {"WGOCTOPUS_OIDC_ROLE_MAP": "broken"},
        # *_FILE secrets
        {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": str(secret)}, {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": str(secret), "WGOCTOPUS_TELEGRAM_TOKEN": "plain"},
        {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": str(empty)}, {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": missing},
        {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": ""}, {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": "", "WGOCTOPUS_TELEGRAM_TOKEN": "plain"},
        {"WGOCTOPUS_WEB_ADMIN_PASSWORD_FILE": str(secret)}, {"WGOCTOPUS_WEB_ADMIN_PASSWORD_FILE": missing},
        {"WGOCTOPUS_WEB_ADMIN_PASSWORD_FILE": str(secret), "WGOCTOPUS_WEB_ADMIN_PASSWORD": "p"},
        {"WGOCTOPUS_OIDC_CLIENT_SECRET_FILE": str(secret)}, {"WGOCTOPUS_OIDC_CLIENT_SECRET_FILE": missing},
        {"WGOCTOPUS_OIDC_CLIENT_SECRET_FILE": str(empty), "WGOCTOPUS_OIDC_CLIENT_SECRET": "x"},
        {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": str(secret), "WGOCTOPUS_TELEGRAM_CHAT_ID": "1"},
    ]
    return cases


def _same(old, new):
    if isinstance(old, Exception) or isinstance(new, Exception):
        assert type(old) is type(new), (old, new)
        assert str(old) == str(new)
    else:
        assert old == new
        assert type(old.telegram_token) is type(new.telegram_token)


def test_golden_equivalence_matrix(tmp_path, monkeypatch):
    cases = _matrix(tmp_path)
    assert len(cases) > 200
    for env in cases:
        old = _run_old(monkeypatch, env)
        new = _run_new(env)
        try:
            _same(old, new)
        except AssertionError:
            print("MISMATCH", env)
            raise
    # and the thin wrapper reads os.environ
    monkeypatch.setattr(os, "environ", {"WGOCTOPUS_FAILOVER_MODE": "off"})
    assert Settings.from_env().failover_mode == "off"


def test_default_settings_equal_empty_env():
    assert build_settings({}, {}) == Settings()


def test_parse_ignoreip_still_exported():
    assert parse_ignoreip("1.1.1.1 1.1.1.1") == ("1.1.1.1",)


# ---------------------------------------------------------------- resolver

from wgoctopus_orch.settings_registry import (
    CLASS_A_KEYS,
    REGISTRY,
    SPECS,
    StoredValue,
    describe,
    resolve,
)


def test_registry_covers_every_settings_field():
    from dataclasses import fields
    assert {f.name for f in fields(Settings)} <= set(REGISTRY)
    assert len(REGISTRY) == len(SPECS)
    assert {"database_url", "data_dir", "master_key", "schema_path", "migrations_path", "alembic_config",
            "auto_migrate", "bootstrap_file", "bootstrap_apply",
            "api_host", "api_port", "api_docs", "api_allow_no_auth", "reconciler_enabled"} == set(CLASS_A_KEYS)


def test_precedence_env_file_db_default(tmp_path):
    spec = REGISTRY["failover_mode"]
    rows = {"failover_mode": StoredValue("off", "db")}
    assert resolve(spec, {}, {}).source == "default"
    db = resolve(spec, {}, rows)
    assert (db.value, db.source, db.locked) == ("off", "db", False)
    boot = resolve(spec, {}, {"failover_mode": StoredValue("auto", "bootstrap")})
    assert (boot.value, boot.source) == ("auto", "bootstrap")
    env = resolve(spec, {"WGOCTOPUS_FAILOVER_MODE": "auto"}, rows)
    assert (env.value, env.source, env.locked) == ("auto", "env", True)
    # present-but-empty counts as set
    with pytest.raises(ValueError):
        resolve(spec, {"WGOCTOPUS_FAILOVER_MODE": ""}, rows)
    # secrets: *_FILE wins (as before), then env, then db, then default
    secret = REGISTRY["telegram_token"]
    path = tmp_path / "t"
    path.write_text(" filetoken \n")
    db_rows = {"telegram_token": StoredValue("dbtoken")}
    from_file = resolve(secret, {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": str(path), "WGOCTOPUS_TELEGRAM_TOKEN": "e"}, db_rows)
    assert (from_file.value, from_file.source, from_file.raw_from_file) == ("filetoken", "env", True)
    assert resolve(secret, {"WGOCTOPUS_TELEGRAM_TOKEN": "e"}, db_rows).value == "e"
    assert resolve(secret, {}, db_rows).value == "dbtoken"
    assert resolve(secret, {}, {}).value is None
    with pytest.raises(ValueError, match="cannot read WGOCTOPUS_TELEGRAM_TOKEN_FILE"):
        resolve(secret, {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": str(tmp_path / "nope")}, {})


def test_class_a_ignores_db():
    spec = REGISTRY["bootstrap_file"]
    result = resolve(spec, {}, {"bootstrap_file": StoredValue("/db.yaml")})
    assert result.value is None and result.source == "default" and result.locked
    assert resolve(REGISTRY["database_url"], {}, {"database_url": StoredValue("x")}).value == "sqlite:///./wgoctopus.db"
    # the master key file is never read by the resolver
    assert resolve(REGISTRY["master_key"], {"WGOCTOPUS_MASTER_KEY_FILE": "/nonexistent"}, {}).source == "env"


def test_db_values_feed_settings_and_derived_values():
    rows = {"failover_mode": StoredValue("off"), "failover_down_seconds": StoredValue(33.0),
            "alert_kinds": StoredValue(["node.drift"]), "telegram_allowed_user_ids": StoredValue([1, 2]),
            "telegram_token": StoredValue("t"), "telegram_chat_id": StoredValue("9"),
            "ssh_tofu": StoredValue(True), "fail2ban_ignoreip": StoredValue(["10.0.0.0/8"])}
    settings = build_settings({}, rows)
    assert settings.failover_mode == "off" and settings.failover_down_seconds == 33
    assert settings.alert_kinds == ("node.drift",) and settings.telegram_allowed_user_ids == (1, 2)
    assert settings.ssh_tofu is True and settings.fail2ban_ignoreip == ("10.0.0.0/8",)
    # derived: alerts auto -> on because token + chat id come from the database; buttons follow
    assert settings.alerts_enabled and settings.telegram_buttons and settings.telegram_failover_buttons
    # env still wins over a database row
    assert build_settings({"WGOCTOPUS_FAILOVER_MODE": "auto"}, rows).failover_mode == "auto"
    # derived keys are reported as configured ("auto") and effective values
    info = {item.key: item for item in describe({}, rows)}
    assert info["alerts_enabled"].value == "auto" and info["alerts_enabled"].effective is True
    with pytest.raises(ValueError, match="requires Telegram token"):
        build_settings({"WGOCTOPUS_ALERTS_ENABLED": "true"}, {})
    with pytest.raises(ValueError, match="must be off, confirm, or auto"):
        build_settings({}, {"failover_mode": StoredValue("bogus")})


def test_describe_never_leaks_secrets(tmp_path):
    path = tmp_path / "pw"
    path.write_text("s3cret-file\n")
    env = {"WGOCTOPUS_WEB_ADMIN_PASSWORD_FILE": str(path), "WGOCTOPUS_OIDC_CLIENT_SECRET": "s3cret-env"}
    rows = {"telegram_token": StoredValue("s3cret-db")}
    items = describe(env, rows)
    assert {item.key for item in items} == set(REGISTRY)
    by_key = {item.key: item for item in items}
    for key, source in (("web_admin_password", "env"), ("oidc_client_secret", "env"), ("telegram_token", "db")):
        item = by_key[key]
        assert item.secret and item.is_set and item.source == source
        assert item.value is None and item.effective is None
    assert not by_key["master_key"].is_set and by_key["failover_mode"].value == "confirm"
    assert "s3cret" not in repr(items)
