"""HTTP API for the orchestrator service."""
# ruff: noqa: B008, C408, BLE001
import asyncio
import ipaddress
import logging
import os
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from contextvars import ContextVar
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import httpx
from fastapi import (
    APIRouter,
    Body,
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator
from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session, aliased

from . import (
    agent_images,
    api_tokens,
    bootstrap,
    bot_notifications,
    key_rotation,
    scheduled_backup,
    service,
    settings_api,
    settings_store,
    ssh_keys,
    webauth,
    webui,
)
from . import oidc as oidc_mod
from . import service_users as users
from . import setup as setup_mode
from .alerts import AlertDispatcher, NotifyError, TelegramNotifier
from .backend import backend_details, hop_link_details, require_instance_backend, validate_node_backends
from .config import DatabaseURLInvalid, database_url, validate_database_url
from .crypto import Crypto
from .db import consumer_scope, make_engine, make_session_factory, upgrade_to_head
from .device_stats import (
    device_stats,  # noqa: F401 - compatibility import for existing callers
    peer_snapshot_is_stale,
    stored_peer_stats,
)
from .events_retention import retention_loop
from .failover import FailoverError, build_failover
from .health import HealthChecker
from .keystore import DeferredCrypto, data_dir_for, load_crypto
from .metrics import render_metrics
from .operation_lifecycle import open_manager
from .models import (
    AgentImage,
    Event,
    FailoverProposal,
    HopLink,
    Instance,
    Node,
    NodeObserved,
    NodeRevision,
    NodeRevisionHistory,
    Peer,
    PeerStats,
    Placement,
    Probe,
    ProvisionJob,
    SshKey,
    User,
    UserInstanceAccess,
    UserRequest,
    WebAccount,
)
from .peer_visibility import ordinary_peer
from .provision import ProvisionError, ProvisionRunner, validate_options
from .pull_server import PullServer
from .dangerous_approvals import DangerousApprovalStore
from .reconciler import build_reconciler
from .renderer import active_placement, probe_iface_name
from .revision_history import (
    ensure_revision_snapshot,
    load_state,
    mask_state,
    restore_revision,
    state_diff,
)
from .settings_live import LiveSettings

log = logging.getLogger(__name__)


def _token():
    token = os.getenv("WGOCTOPUS_API_TOKEN")
    path = os.getenv("WGOCTOPUS_API_TOKEN_FILE")
    if token is None and path:
        try:
            token = Path(path).read_text().strip()
        except OSError as exc:
            raise RuntimeError("cannot read WGOCTOPUS_API_TOKEN_FILE") from exc
    return token


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")

class ResolveUserIn(Strict):
    tg_id: int
    username: str | None
    language: str | None

class UserEnsureIn(Strict):
    role: str = Field(default="user", pattern="^(admin|user)$")
    config_limit: int = Field(default=3, ge=-1)

class UserPatchIn(Strict):
    role: str | None = Field(default=None, pattern="^(admin|operator|viewer|user)$")
    config_limit: int | None = Field(default=None, ge=-1)
    tg_username: str | None = None

class InstanceAccessIn(Strict):
    device_limit: int | None = Field(default=None, ge=-1)

class DisableIn(Strict):
    by: str

class RequestIn(Strict):
    type: str = Field(pattern="^(access|limit)$")
    tg_id: int
    username: str | None
    first_name: str | None
    last_name: str | None
    requested_limit: int | None = Field(default=None, ge=-1)
    instance_id: int | None = Field(default=None, ge=1)

class DecisionIn(Strict):
    admin_tg_id: int
    admin_username: str | None

class ApproveIn(DecisionIn):
    default_limit: int = Field(default=3, ge=-1)
    instance_ids: list[int] | None = None


class NotificationAckIn(Strict):
    attempts: int = Field(ge=0)
    ok: bool
    error: str | None = None
    permanent: bool = False


class NotificationReplayIn(Strict):
    request_id: int

class RefsIn(Strict):
    refs: list[tuple[int, int]]


class AddressIn(Strict):
    address: str
    prefix_len: int | None = Field(default=None, ge=0, le=128)
    interface: str | None = None
    mode: str = Field(default="static", pattern="^(static|dynamic|unknown)$")
    gateway: str | None = None
    note: str | None = None
    source: str = Field(default="manual", pattern="^(manual|discovered)$")


class AddressPatch(Strict):
    prefix_len: int | None = Field(default=None, ge=0, le=128)
    interface: str | None = None
    mode: str | None = Field(default=None, pattern="^(static|dynamic|unknown)$")
    gateway: str | None = None
    note: str | None = None


class InstanceIn(Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9-]{0,14}$")
    listen_port: int = Field(ge=1, le=65535)
    address: str
    obfuscation: dict | None = None
    cps_profile: str | None = Field(default=None, pattern="^(none|quic_initial|tls_client_hello|dns_query|wireguard_noise|sip|random)$")
    intensity: str = Field(default="medium", pattern="^(low|medium|high)$")
    awg_version: str | None = Field(default=None, pattern="^(2.0|3.0|3.1)$")
    mtu: int | None = Field(default=None, ge=576, le=9000)
    egress_interface: str | None = None
    snat_ip: str | None = None
    endpoint_host: str | None = None
    client_dns: str | None = None
    client_keepalive: int | None = Field(default=None, ge=0, le=65535)
    client_allowed_ips: str | None = None
class InstanceImportIn(Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9-]{0,14}$")
    config: str = Field(min_length=1)
    endpoint_host: str | None = None
    address: str | None = None

    @field_validator("config")
    @classmethod
    def enforce_config_size(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 262_144:
            raise HTTPException(413, "configuration file exceeds 256 KiB")
        return value


class InstancePatch(Strict):
    listen_port: int | None = Field(default=None, ge=1, le=65535)
    mtu: int | None = Field(default=None, ge=576, le=9000)
    egress_interface: str | None = None
    snat_ip: str | None = None
    endpoint_host: str | None = None
    client_dns: str | None = None
    client_keepalive: int | None = Field(default=None, ge=0, le=65535)
    client_allowed_ips: str | None = None


class AwgGenerateIn(Strict):
    awg_version: str = Field(default="3.1", pattern="^(2.0|3.0|3.1)$")
    mtu: int | None = Field(default=None, ge=576, le=9000)
    intensity: str = Field(default="medium", pattern="^(low|medium|high)$")
    mode: str = Field(default="normal", pattern="^(router|extreme|normal)$")
    junk_level: int | None = Field(default=None, ge=0, le=15)
    size_class: str | None = Field(default=None, pattern="^(low|med|high)$")
    s1: int | None = Field(default=None, ge=1, le=150)
    s2: int | None = Field(default=None, ge=1, le=150)
    s3: int | None = Field(default=None, ge=1, le=64)
    s4: int | None = Field(default=None, ge=1, le=32)
    narrow_h: bool = False
    header_protection: bool | None = None
    content_padding: bool | None = None
    random_timings: bool = True
    random_trailers: bool | None = None
    disable_cookies: bool = False
    disable_h: bool = False
    unite_s: bool = False
    mimic_profile: str = Field(default="none", pattern="^(quic_initial|quic_0rtt|tls_client_hello|dtls_1_2|dtls_1_3|http3|dns_query|wireguard_noise|sip|stun|random|none)$")
    mimic_host: str | None = Field(default=None, max_length=253, pattern=r"^[A-Za-z0-9.-]+$")
    version: str | None = Field(default=None, pattern="^(2.0|3.0|3.1)$")

    @model_validator(mode="before")
    @classmethod
    def version_alias(cls, values):
        if isinstance(values, dict) and values.get("version") is not None:
            values = dict(values)
            if "awg_version" in values and values["awg_version"] != values["version"]:
                raise ValueError("version and awg_version must match")
            values["awg_version"] = values.pop("version")
        return values


class AwgValidateIn(Strict):
    awg_version: str = Field(default="3.1", pattern="^(2.0|3.0|3.1)$")
    mtu: int = Field(default=1280, ge=576, le=9000)
    obfuscation: dict
    version: str | None = Field(default=None, pattern="^(2.0|3.0|3.1)$")

    @model_validator(mode="before")
    @classmethod
    def version_alias(cls, values):
        if isinstance(values, dict) and values.get("version") is not None:
            values = dict(values)
            if "awg_version" in values and values["awg_version"] != values["version"]:
                raise ValueError("version and awg_version must match")
            values["awg_version"] = values.pop("version")
        return values


class InstanceObfuscationPatch(Strict):
    obfuscation: dict | None = None
    awg_version: str | None = Field(default=None, pattern="^(2.0|3.0|3.1)$")
    mtu: int | None = Field(default=None, ge=576, le=9000)
    intensity: str = Field(default="medium", pattern="^(low|medium|high)$")
    confirm_break_clients: StrictBool = False


class PlacementIn(Strict):
    bind_ip: str | None = None
    role: str = Field(default="active", pattern="^(active|standby)$")
    weight: int = Field(default=1, ge=1)


class ProvisionIn(Strict):
    options: dict | None = None
    confirm_protected: bool = False
    harden: bool | None = None
    ssh_password: str | None = None


class NodeIn(Strict):
    name: str
    ssh_host: str | None = None
    ssh_port: int = Field(default=22, ge=1, le=65535)
    ssh_user: str | None = None
    ssh_private_key: str | None = None
    ssh_public_key: str | None = None
    ssh_password: str | None = None
    ssh_key_id: int | None = Field(default=None, ge=1)
    mgmt_mode: str = Field(default="push", pattern="^(push|pull|auto)$")
    pull_public_key: str | None = None
    agent_port: int = Field(default=18080, ge=1, le=65535)
    agent_token: str | None = None
    egress_interface: str | None = None
    snat_ip: str | None = None
    enabled: bool = True
    kind: str = Field(default="awg", pattern="^(awg|hop)$")
    wan_interface: str | None = None
    hop_ip: str | None = None
    backend_ip: str | None = None
    protected: bool = False
    provision: dict | None = None
    addresses: list[AddressIn] | None = None

    @field_validator("hop_ip", "backend_ip")
    @classmethod
    def ipv4(cls, value):
        if value is not None and ipaddress.ip_address(value).version != 4:
            raise ValueError("must be an IPv4 address")
        return value

    @model_validator(mode="after")
    def valid_kind_fields(self):
        if self.mgmt_mode == "pull":
            self.ssh_host = self.ssh_host or "-"
            self.ssh_user = self.ssh_user or "pull"
        elif not self.ssh_host or not self.ssh_user:
            raise ValueError("ssh_host and ssh_user are required unless mgmt_mode is pull")
        if self.kind == "awg" and (self.wan_interface is not None or self.hop_ip is not None):
            raise ValueError("awg nodes cannot set wan_interface or hop_ip")
        return self

    @field_validator("pull_public_key")
    @classmethod
    def public_key(cls, value):
        return _normalize_pull_key(value)

    @field_validator("ssh_public_key")
    @classmethod
    def ssh_key(cls, value):
        return _normalize_pull_key(value)

    @field_validator("ssh_private_key")
    @classmethod
    def private_ssh_key(cls, value):
        if value is not None:
            try:
                asyncssh.import_private_key(value)
            except (ValueError, asyncssh.Error):
                raise ValueError("invalid OpenSSH private key") from None
        return value

class PeerIn(Strict):
    name: str | None = None
    owner: str | None = None


class PeerPatch(Strict):
    enabled: StrictBool | None = None
    owner: str | None = None
    name: str | None = None


class NodePatch(Strict):
    name: str | None = Field(default=None, min_length=1)
    ssh_host: str | None = None
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    ssh_user: str | None = None
    ssh_private_key: str | None = None
    ssh_public_key: str | None = None
    ssh_password: str | None = None
    mgmt_mode: str | None = Field(default=None, pattern="^(push|pull|auto)$")
    pull_public_key: str | None = None
    agent_port: int | None = Field(default=None, ge=1, le=65535)
    agent_token: str | None = None
    egress_interface: str | None = None
    snat_ip: str | None = None
    enabled: bool | None = None
    protected: bool | None = None
    provision: dict | None = None
    kind: str | None = Field(default=None, pattern="^(awg|hop)$")
    wan_interface: str | None = None
    hop_ip: str | None = None
    backend_ip: str | None = None
    ssh_key_id: int | None = Field(default=None, ge=1)

    @field_validator("ssh_public_key")
    @classmethod
    def ssh_key(cls, value):
        return _normalize_pull_key(value)

    @field_validator("ssh_private_key")
    @classmethod
    def private_ssh_key(cls, value):
        if value is not None:
            try:
                asyncssh.import_private_key(value)
            except (ValueError, asyncssh.Error):
                raise ValueError("invalid OpenSSH private key") from None
        return value

    @field_validator("hop_ip", "backend_ip")
    @classmethod
    def ipv4(cls, value):
        if value is not None and ipaddress.ip_address(value).version != 4:
            raise ValueError("must be an IPv4 address")
        return value

    @field_validator("pull_public_key")
    @classmethod
    def public_key(cls, value):
        return _normalize_pull_key(value)


def _normalize_pull_key(value):
    if value is None:
        return None
    try:
        if not value.startswith(("ssh-", "ecdsa-", "sk-")) or "\n" in value or "\r" in value:
            raise ValueError
        key = asyncssh.import_public_key(value)
        normalized = key.export_public_key("openssh").decode().split()
        return " ".join(normalized[:2])
    except (ValueError, asyncssh.Error, TypeError):
        raise ValueError("invalid OpenSSH public key") from None


class DeviceIn(Strict):
    instance_id: int
    name: str | None = None
    admin_bypass: StrictBool = False


class DevicePatchIn(Strict):
    name: str | None = None
    enabled: StrictBool | None = None


class SwitchIn(Strict):
    node_id: int


class ProbeIn(Strict):
    hop_id: int
    instance_id: int
    runner_node_id: int


def create_app(*, session_factory=None, reconciler=None, crypto=None, migrate=None, alerts=None, notifier=None, failover=None, bot=None, pull_server=None, provision=None, oidc_transport=None):
    if session_factory is not None and migrate is True:
        raise ValueError("Migrate injected session factories separately")
    try:
        return _create_app(session_factory=session_factory, reconciler=reconciler, crypto=crypto,
                           migrate=migrate, alerts=alerts, notifier=notifier, failover=failover,
                           bot=bot, pull_server=pull_server, provision=provision, oidc_transport=oidc_transport)
    except DatabaseURLInvalid:
        raise DatabaseURLInvalid("Database configuration error: a file-backed SQLite database is required; see docs/backup-restore.md") from None
    except (sqlite3.DatabaseError, DBAPIError):
        raise RuntimeError("Database access error; see docs/backup-restore.md") from None
    except _FactorySettingsError:
        raise RuntimeError("Application settings configuration failed; see docs/backup-restore.md") from None
    except Exception:
        raise RuntimeError("Application factory construction failed; see docs/backup-restore.md") from None


_lifespan_failure = ContextVar('lifespan_failure', default=None)

_RECOVERY_MESSAGES = {
    'missing': 'Database missing; use recovery before startup',
    'corrupt': 'Database corrupt; use recovery before startup',
    'uninitialized': 'Database uninitialized; use recovery before startup',
    'schema mismatch': 'Database schema mismatch; use recovery before startup',
    'integrity check inconclusive': 'Database integrity check inconclusive; use recovery before startup',
    'open failed': 'Database open failed; use recovery before startup',
    'access error': 'Database access error',
    'key': 'Master key could not be loaded or verified',
    'migration': 'Database migration failed',
    'ownership busy': 'Database ownership is busy',
    'ownership': 'Database ownership or recovery state error',
}


class _SafeServerApp(FastAPI):
    async def __call__(self, scope, receive, send):
        if scope['type'] != 'lifespan':
            return await super().__call__(scope, receive, send)
        started = False
        shutdown_requested = False
        terminal = False

        async def safe_receive():
            nonlocal shutdown_requested
            message = await receive()
            if message['type'] == 'lifespan.shutdown':
                shutdown_requested = True
            return message

        async def safe_send(message):
            nonlocal started, terminal
            if message['type'] == 'lifespan.startup.complete':
                started = True
            elif message['type'] in ('lifespan.startup.failed', 'lifespan.shutdown.failed'):
                terminal = True
                phase = 'shutdown' if message['type'] == 'lifespan.shutdown.failed' else 'startup'
                category = (_RECOVERY_MESSAGES.get(_lifespan_failure.get(), 'Application startup failed')
                            if phase == 'startup' else 'Application shutdown failed')
                message = {'type': message['type'], 'message': f'{category}; see docs/backup-restore.md'}
            elif message['type'] == 'lifespan.shutdown.complete':
                terminal = True
            await send(message)

        token = _lifespan_failure.set('protocol')
        try:
            try:
                await super().__call__(scope, safe_receive, safe_send)
            except Exception as exc:
                phase = 'shutdown' if started else 'startup'
                if not terminal and (not started or shutdown_requested):
                    await safe_send({'type': f'lifespan.{phase}.failed'})
                if isinstance(exc, _LifespanConfigurationError):
                    raise _LifespanConfigurationError('observation-only configuration failed') from None
                if isinstance(exc, _LifespanIdentityError):
                    raise _LifespanIdentityError('conflict', 'reserved system username has a conflicting identity') from None
                category = (_RECOVERY_MESSAGES.get(_lifespan_failure.get(), 'Application startup failed')
                            if phase == 'startup' else 'Application shutdown failed')
                raise _LifespanError(f'{category}; see docs/backup-restore.md') from None
        finally:
            _lifespan_failure.reset(token)


class _FactorySettingsError(Exception):
    pass


class _LifespanError(RuntimeError):
    pass


class _LifespanConfigurationError(ValueError):
    pass


class _LifespanIdentityError(users.UserError):
    pass


def _create_app(*, session_factory=None, reconciler=None, crypto=None, migrate=None, alerts=None, notifier=None, failover=None, bot=None, pull_server=None, provision=None, oidc_transport=None):
    if session_factory is None:
        from sqlalchemy.engine import make_url
        parsed = make_url(validate_database_url(database_url()))
        db_url = parsed.set(database=os.path.abspath(parsed.database)).render_as_string(hide_password=False)
    else:
        db_url = None
    engine = make_engine(db_url) if session_factory is None else None
    sessions = make_session_factory(engine) if session_factory is None else session_factory
    if crypto is None and session_factory is None:
        cipher = DeferredCrypto()  # real key is loaded in lifespan, after migrations
        defer_crypto = True
    else:
        cipher = crypto or Crypto()
        defer_crypto = False
    enabled = os.getenv("WGOCTOPUS_RECONCILER_ENABLED", "true").lower() == "true"
    try:
        alert_settings = LiveSettings(os.environ)  # database is attached in lifespan
    except Exception:
        raise _FactorySettingsError() from None
    failover_keys = {
        "mode": "failover_mode",
        "down_seconds": "failover_down_seconds",
        "proposal_ttl_seconds": "failover_proposal_ttl_seconds",
        "cooldown_seconds": "failover_cooldown_seconds",
        "eval_interval": "failover_eval_interval",
    }

    def failover_settings_view():
        values = {key: alert_settings.get(name).value for key, name in failover_keys.items()}
        sources = {key: alert_settings.get(name).source for key, name in failover_keys.items()}
        return values | {
            "enabled": values["mode"] != "off",
            "locked": {key: source == "env" for key, source in sources.items()},
            "source": sources,
        }

    def save_failover_settings(values):
        names = {failover_keys[key]: value for key, value in values.items()}
        for name, value in names.items():
            settings_store.validate_value(name, value)  # reject everything before writing anything
        for name, value in names.items():
            item = alert_settings.get(name)
            if item.locked or (item.source == "db" and item.value == value):
                continue
            alert_settings.write(name, value, "ui")
        return failover_settings_view()
    # Always present; ttl/idle are read per use, and the web gate is checked per request.
    app_web_sessions = webauth.SessionStore(sessions, ttl_seconds=lambda: alert_settings.web_session_ttl,
                                            idle_seconds=lambda: alert_settings.web_session_idle)
    app_web_throttle = webauth.LoginThrottle()
    setup_state = setup_mode.SetupState()

    def pull_event(kind, node_id):
        try:
            with sessions() as session:
                service._event(session, kind, str(node_id), {})
                session.commit()
            if kind == "node.pull_connected" and app.state.reconciler:
                app.state.reconciler.kick(node_id, force=True)
        except Exception as exc:
            log.error("Pull callback failed (%s)", type(exc).__name__)

    @asynccontextmanager
    async def lifespan(app):
        with consumer_scope(sessions):
            async with running(app):
                yield

    @asynccontextmanager
    async def running(app):
        owned_pull_server = None
        health_task = None
        operation_manager = None
        startup_owner = None
        # The engine is lazy. Guard migrations and keep restore out past manager shutdown.
        try:
            if engine is not None:
                from . import ownership
                try:
                    path = ownership._database_path(db_url, allow_missing=True)
                    if ownership._info(path) is None:
                        from . import restore_transaction as tx
                        startup_owner = tx._reserve_missing(path)
                    else:
                        startup_owner = ownership.acquire(db_url)
                except ownership.OwnershipError as exc:
                    reason = 'ownership busy' if isinstance(exc, ownership.OwnershipBusy) else 'ownership'
                    _lifespan_failure.set(reason)
                    log.error("%s; see docs/backup-restore.md", _RECOVERY_MESSAGES[reason])
                    raise _LifespanError(f'{_RECOVERY_MESSAGES[reason]}; see docs/backup-restore.md') from None
                from .startup_recovery import recovery_reason
                try:
                    reason = recovery_reason(db_url)
                except (sqlite3.DatabaseError, DBAPIError):
                    if _lifespan_failure.get() == 'protocol':
                        _lifespan_failure.set('access error')
                    log.error("Database access error; see docs/backup-restore.md")
                    raise _LifespanError("Database access error; see docs/backup-restore.md") from None
                auto_init = os.getenv('WGOCTOPUS_AUTO_INIT', '').lower() == 'true'
                if reason and not (reason == 'missing' and auto_init):
                    if reason in _RECOVERY_MESSAGES and _lifespan_failure.get() == 'protocol':
                        _lifespan_failure.set(reason)
                    raise _LifespanError(f'Database {reason}; use recovery before startup; see docs/backup-restore.md')
            if session_factory is None:
                try:
                    from . import ownership
                    from .startup_recovery import KeyVerificationFailure, verify_before_migration
                    path = ownership._database_path(db_url, allow_missing=True)
                    migrate_db = migrate if migrate is not None else os.getenv("WGOCTOPUS_AUTO_MIGRATE", "true").lower() == "true"
                    if reason == 'missing':
                        from .startup_recovery import initialize_missing
                        if not auto_init or not migrate_db:
                            raise RuntimeError("Cannot initialize without auto-init and migrations")
                        if initialize_missing(path, crypto=crypto):
                            raise RuntimeError("Database initialization failed")
                    else:
                        try:
                            at_head = (verify_before_migration(db_url, crypto=crypto) if crypto is not None
                                       else verify_before_migration(db_url))
                        except (sqlite3.DatabaseError, DBAPIError):
                            _lifespan_failure.set('access error')
                            log.error("Database access error; see docs/backup-restore.md")
                            raise _LifespanError("Database access error; see docs/backup-restore.md") from None
                        if not at_head:
                            if not migrate_db:
                                _lifespan_failure.set('schema mismatch')
                                raise _LifespanError(_RECOVERY_MESSAGES['schema mismatch'])
                            upgrade_to_head(db_url)
                except _LifespanError:
                    raise
                except KeyVerificationFailure:
                    _lifespan_failure.set('key')
                    log.error("Master key could not be loaded or verified; see docs/backup-restore.md")
                    raise _LifespanError("Master key could not be loaded or verified; see docs/backup-restore.md") from None
                except ownership.OwnershipError as exc:
                    reason = 'ownership busy' if isinstance(exc, ownership.OwnershipBusy) else 'ownership'
                    _lifespan_failure.set(reason)
                    log.error("%s; see docs/backup-restore.md", _RECOVERY_MESSAGES[reason])
                    raise _LifespanError(f'{_RECOVERY_MESSAGES[reason]}; see docs/backup-restore.md') from None
                except Exception:
                    _lifespan_failure.set('migration')
                    log.error("Database migration failed; see docs/backup-restore.md")
                    raise _LifespanError("Database migration failed; see docs/backup-restore.md") from None
            if defer_crypto:
                try:
                    cipher.bind(load_crypto(sessions, data_dir_for(db_url if db_url is not None else database_url())))
                except (sqlite3.DatabaseError, DBAPIError):
                    _lifespan_failure.set('access error')
                    log.error("Database access error; see docs/backup-restore.md")
                    raise _LifespanError("Database access error; see docs/backup-restore.md") from None
                except (RuntimeError, OSError):
                    _lifespan_failure.set('key')
                    log.error("Master key could not be loaded or verified; see docs/backup-restore.md")
                    raise _LifespanError("Master key could not be loaded or verified; see docs/backup-restore.md") from None
                app.state.key_info = cipher.info
            if startup_owner is None:
                operation_manager = await open_manager(sessions)
            else:
                operation_manager = await open_manager(sessions, owner=startup_owner)
                startup_owner = None
            app.state.operation_manager = operation_manager
            from .operation_queue import OperationQueue
            app.state.operation_queue = OperationQueue(operation_manager)
            with sessions.begin() as session:
                try:
                    users.ensure_system_user(session)
                except users.UserError:
                    raise _LifespanIdentityError('conflict', 'reserved system username has a conflicting identity') from None
            try:
                api_tokens.adopt_legacy_hash(sessions, cipher)  # needs the key; must precede the first request
            except Exception:  # an unmigrated or unavailable database is reported by the readiness checks
                log.error("could not adopt a legacy API token hash")
            alert_settings.attach_db(sessions, cipher)
            def validate_observation_mode():
                if not alert_settings.reconcile_observation_only:
                    return
                if reconciler is not None or pull_server is not None:
                    raise _LifespanConfigurationError("observation-only reconciliation requires the built-in reconciler and no pull server")
                if (alert_settings.transport != "ssh" or alert_settings.ssh_tofu or
                        alert_settings.pull_listen or
                        (alert_settings.bootstrap_file and alert_settings.bootstrap_apply)):
                    raise _LifespanConfigurationError("observation-only reconciliation requires pinned SSH, no pull listener, and no bootstrap apply")

            validate_observation_mode()
            if not alert_settings.reconcile_observation_only:
                from .reconciler import invalidate_bind_acks
                with sessions.begin() as session:
                    invalidate_bind_acks(session)
            service.set_revision_keep_source(lambda: alert_settings.revision_history_keep)
            if alert_settings.web_enabled and alert_settings.web_admin_password:
                with sessions.begin() as session:
                    account = session.scalar(select(WebAccount).where(
                        WebAccount.username == alert_settings.web_admin_username.lower()
                    ))
                    if account is None:
                        webauth.create_account(session, alert_settings.web_admin_username, alert_settings.web_admin_password, "admin")
                    else:
                        # env-managed admin: re-apply only when the value changed (a matching hash is never rewritten)
                        stale = not (account.password_hash and webauth.verify_password(alert_settings.web_admin_password, account.password_hash))
                        if stale or not account.web_enabled:
                            account.web_enabled = True
                            account.role = "admin"
                            account.source = "local"
                        if stale:
                            account.password_hash = webauth.hash_password(alert_settings.web_admin_password)
                            webauth._event(session, "web_account.updated", account.username, {"reason": "env_password"})
                            log.warning("admin password re-applied from env")
            setup_state.begin(sessions, web_enabled=alert_settings.web_enabled,
                              password_configured=bool(alert_settings.web_admin_password),
                              oidc_enabled=bool(alert_settings.oidc_enabled), data_dir=data_dir_for(db_url if db_url is not None else database_url()))
            app.state.bootstrap_last_apply = None
            if alert_settings.bootstrap_file and alert_settings.bootstrap_apply:
                try:
                    doc = bootstrap.load_yaml(Path(alert_settings.bootstrap_file).read_text())
                    result = bootstrap.apply_bootstrap(sessions, doc, crypto=cipher, live=alert_settings)
                    app.state.bootstrap_last_apply = {"at": time.time(), "ok": True, "summary": {k: sum(map(len, getattr(result, k).values())) for k in ("created", "updated", "unchanged", "pruned")}}
                except Exception:
                    log.error("Bootstrap configuration failed")
                    raise _LifespanError("Bootstrap configuration failed; see docs/backup-restore.md") from None
            # Bootstrap may seed and reload settings. Freeze the effective mode only afterwards.
            validate_observation_mode()
            observation_only = alert_settings.reconcile_observation_only
            app.state.observation_only = observation_only
            app.state.provision = provision or ProvisionRunner(
                sessions, cipher, alert_settings, operation_manager=operation_manager)
            try:
                if not observation_only:
                    app.state.provision.recover_interrupted()
                    if enabled:
                        app.state.provision.auto_provision()
            except Exception as exc:
                log.error("Provisioning startup failed (%s)", type(exc).__name__)
            if pull_server is not None:
                app.state.pull_server = pull_server
            elif alert_settings.pull_listen:
                owned_pull_server = PullServer(sessions, settings=alert_settings,
                    on_connect=lambda node_id: asyncio.create_task(asyncio.to_thread(pull_event, "node.pull_connected", node_id)),
                    on_disconnect=lambda node_id: asyncio.create_task(asyncio.to_thread(pull_event, "node.pull_disconnected", node_id)))
                app.state.pull_server = owned_pull_server
                await owned_pull_server.start()
            else:
                app.state.pull_server = None
            app.state.reconciler = (build_reconciler(alert_settings, sessions, pull_server=app.state.pull_server)
                                    if reconciler is None and enabled else reconciler)
            if alerts is not None:
                app.state.alerts = alerts
            elif alert_settings.alerts_enabled:
                app.state.alerts = AlertDispatcher(sessions, notifier or TelegramNotifier(
                    alert_settings.telegram_token, alert_settings.telegram_chat_id,
                    api_base=alert_settings.telegram_api_base,
                    message_thread_id=alert_settings.telegram_message_thread_id), delay_seconds=alert_settings.alert_delay_seconds,
                    max_per_minute=alert_settings.alert_max_per_minute, poll_seconds=alert_settings.alert_poll_seconds,
                    kinds=alert_settings.alert_kinds, buttons_enabled=(alert_settings.telegram_buttons_enabled or alert_settings.telegram_failover_buttons) and alert_settings.alerts_enabled)
            else:
                app.state.alerts = None
            stop = asyncio.Event()
            if db_url is not None:
                backup_dir, backup_interval = scheduled_backup.settings(db_url)
                backup_task = asyncio.create_task(
                    scheduled_backup.backup_loop(stop, db_url, backup_dir, backup_interval))
            retention_task = asyncio.create_task(
                retention_loop(stop, sessions, lambda: alert_settings.events_retention_days))
            task = asyncio.create_task(app.state.reconciler.run(stop)) if app.state.reconciler else None
            transport_factory = getattr(app.state.reconciler, "transport_factory", None)
            health_checker = (HealthChecker(sessions, transport_factory, alert_settings)
                              if transport_factory and not observation_only else None)
            app.state.health_checker = health_checker
            health_task = asyncio.create_task(health_checker.run(stop)) if health_checker else None
            ssh_pool = getattr(app.state.reconciler, "ssh_pool", None)
            watchdog_task = (asyncio.create_task(ssh_pool.run_watchdog(stop, sessions))
                             if ssh_pool and alert_settings.ssh_watchdog_interval > 0 else None)
            alert_task = asyncio.create_task(app.state.alerts.run(stop)) if app.state.alerts else None
            app.state.failover = None if observation_only else failover
            if not observation_only and app.state.failover is None and app.state.reconciler:
                app.state.failover = build_failover(sessions, app.state.reconciler, alert_settings,
                    on_executed=lambda instance_id, node_id: kick_for_failover(instance_id, node_id))
            async def failover_loop():
                while not stop.is_set():
                    try:
                        app.state.failover.settings = alert_settings.snapshot()
                        await asyncio.to_thread(app.state.failover.evaluate_once)
                    except Exception as exc:
                        log.error("Failover evaluation failed (%s)", type(exc).__name__)
                    try:
                        await asyncio.wait_for(stop.wait(), timeout=alert_settings.failover_eval_interval)
                    except TimeoutError:
                        pass
            failover_task = asyncio.create_task(failover_loop()) if app.state.failover else None
            rotation_task = (asyncio.create_task(
                key_rotation.rotation_loop(stop, alert_settings, cipher, sessions, app.state.operation_queue))
                if not observation_only else None)
            if observation_only:
                app.state.telegram_bot = None
            elif bot is not None:
                app.state.telegram_bot = bot
            elif alert_settings.telegram_buttons_enabled and app.state.failover:
                from .telegram_bot import TelegramBot
                app.state.telegram_bot = TelegramBot(alert_settings.telegram_token, alert_settings.telegram_chat_id,
                    alert_settings.telegram_api_base, httpx.AsyncClient(timeout=alert_settings.telegram_poll_timeout + 5),
                    app.state.failover, sessions, alert_settings.telegram_poll_timeout)
            else:
                app.state.telegram_bot = None
            bot_task = asyncio.create_task(app.state.telegram_bot.run()) if app.state.telegram_bot else None
            yield
        finally:
            try:
                service.set_revision_keep_source(None)
                if 'stop' in locals():
                    stop.set()
                if 'backup_task' in locals():
                    await backup_task
                if 'retention_task' in locals() and retention_task:
                    await retention_task
                if 'bot_task' in locals() and bot_task:
                    bot_task.cancel()
                    try:
                        await bot_task
                    except asyncio.CancelledError:
                        pass
                    await app.state.telegram_bot.client.aclose()
                if 'failover_task' in locals() and failover_task:
                    await failover_task
                if 'rotation_task' in locals() and rotation_task:
                    rotation_task.cancel()
                    try:
                        await rotation_task
                    except asyncio.CancelledError:
                        pass
                if 'task' in locals() and task:
                    app.state.reconciler._kick.set()
                    await task
                if health_task:
                    await health_task
                if 'watchdog_task' in locals() and watchdog_task:
                    await watchdog_task
                if 'ssh_pool' in locals() and ssh_pool:
                    await ssh_pool.close_all()
                if 'alert_task' in locals() and alert_task:
                    await alert_task
                if owned_pull_server:
                    await owned_pull_server.stop()
                if app.state.provision is not None:
                    await app.state.provision.shutdown()
            finally:
                try:
                    if operation_manager is not None:
                        await operation_manager.shutdown()
                finally:
                    if startup_owner is not None:
                        startup_owner.release()
                    if engine:
                        engine.dispose()

    docs = os.getenv("WGOCTOPUS_API_DOCS", "false").lower() == "true"
    app = _SafeServerApp(lifespan=lifespan, openapi_url="/openapi.json" if docs else None,
                  docs_url="/docs" if docs else None)
    app.state.sessions = sessions
    app.state.settings = alert_settings
    app.state.failover_settings_view = failover_settings_view
    app.state.crypto = cipher
    app.state.key_info = getattr(cipher, "info", None)
    app.state.reconciler = reconciler
    app.state.dangerous_approvals = DangerousApprovalStore()
    app.state.alerts = alerts
    app.state.telegram_bot = bot
    app.state.pull_server = pull_server
    app.state.provision = provision
    app.state.bootstrap_last_apply = None
    token = _token()
    allow_no_auth = os.getenv("WGOCTOPUS_API_ALLOW_NO_AUTH", "false").lower() == "true"
    if allow_no_auth and not token:
        log.warning("API authentication disabled; development mode only")

    def db():
        with sessions() as session:
            try:
                yield session
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()

    def auth(authorization: str | None = Header(default=None)):
        if not api_tokens.has_tokens(token, sessions):
            if allow_no_auth:
                return
        elif authorization and authorization.startswith("Bearer ") and api_tokens.verify_api_token(
                authorization[7:], token, sessions):
            return
        raise HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Bearer"})

    app.state.web_sessions, app.state.web_throttle = app_web_sessions, app_web_throttle

    def revoke_sessions_when_disabled(changed):
        if "web_enabled" in changed and not alert_settings.web_enabled:
            revoked = app_web_sessions.revoke_all()
            log.warning("Web access disabled: revoked %d web session(s)", revoked)
    alert_settings.on_change(revoke_sessions_when_disabled)

    def web_gate():
        # 404 with the body of the former "web disabled" routes; evaluated per request so web_enabled is live
        if not alert_settings.web_enabled:
            raise HTTPException(404, detail={"error": "not_found"})

    web_router = APIRouter(dependencies=[Depends(web_gate)])

    def web_actor(min_role="viewer", request: Request = None):
        info = app_web_sessions.lookup(request.cookies.get("wgoctopus_session") if request else None)
        if not info or not webauth.has_role(info.role, min_role):
            raise HTTPException(401 if not info else 403, detail={"error": "authentication_required" if not info else "forbidden"})
        return info

    def require_web(min_role="viewer"):
        def dependency(request: Request, x_csrf_token: str | None = Header(default=None)):
            info = web_actor(min_role, request)
            if request.method != "GET" and not webauth.check_csrf(info, x_csrf_token):
                raise HTTPException(403, detail={"error": "csrf"})
            return info
        return dependency

    def admin_password_locked(username):
        """The env-managed admin keeps the configured password while it is set; the UI/API may not change it."""
        return bool(alert_settings.web_admin_password) and str(username).lower() == alert_settings.web_admin_username.lower()

    def web_error(exc):
        status = {"invalid": 422, "weak_password": 422, "conflict": 409, "not_found": 404, "last_admin": 409,
                  "password_locked_by_env": 409}[exc.code]
        raise HTTPException(status, detail={"error": exc.code}) from None

    def account_json(a):
        return {"username": a.username, "role": a.role, "source": a.source, "enabled": a.enabled,
                "web_enabled": a.web_enabled, "created_at": a.created_at, "last_login_at": a.last_login_at}

    @web_router.post("/auth/login")
    def web_login(body: dict, request: Request, response: Response, s: Session = Depends(db)):
        ip = request.client.host if request.client else ""
        username = body.get("username", "")
        if not isinstance(username, str) or not isinstance(body.get("password"), str):
            raise HTTPException(401, detail={"error": "invalid_credentials"})
        try:
            account = webauth.authenticate_local(s, username, body["password"], app_web_throttle, ip)
        except webauth.WebAuthError as exc:
            if exc.code == "throttled":
                raise HTTPException(429, detail={"error": "throttled"}, headers={"Retry-After": str(app_web_throttle.lockout)}) from None
            raise HTTPException(401, detail={"error": "invalid_credentials"}) from None
        token, csrf = app_web_sessions.create(account.id, ip)
        response.set_cookie("wgoctopus_session", token, httponly=True, samesite="lax", path="/", secure=alert_settings.web_cookie_secure, max_age=alert_settings.web_session_ttl)
        return {"username": account.username, "role": account.role, "csrf_token": csrf}

    oidc_cache = {"key": None, "provider": None}
    oidc_lock = threading.Lock()

    def oidc_get():
        """The OIDC provider for the current oidc_* settings (None when disabled); rebuilt when they change."""
        current = alert_settings.snapshot()
        if not current.oidc_enabled:
            return None
        key = tuple(getattr(current, name) for name in oidc_mod.SETTING_FIELDS)
        with oidc_lock:
            if oidc_cache["key"] != key:
                oidc_cache["key"], oidc_cache["provider"] = key, oidc_mod.OidcProvider(current, transport=oidc_transport)
            return oidc_cache["provider"]
    app.state.oidc_get = oidc_get

    @web_router.get("/auth/oidc/login")
    async def oidc_login(response: Response):
        provider = oidc_get()
        if provider is None:
            raise HTTPException(404, detail={"error": "not_found"})
        try:
            url, state = await provider.start()
        except oidc_mod.OidcError:
            raise HTTPException(502, detail={"error": "oidc_unavailable"}) from None
        response = Response(status_code=303, headers={"Location": url, "Cache-Control": "no-store"})
        response.set_cookie("wgoctopus_oidc", state, httponly=True, samesite="lax", path="/auth/oidc", secure=alert_settings.web_cookie_secure, max_age=oidc_mod.PENDING_TTL)
        return response

    @web_router.get("/auth/oidc/callback")
    async def oidc_callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
        provider = oidc_get()
        if provider is None:
            raise HTTPException(404, detail={"error": "not_found"})

        def deny(reason, status=403):
            with sessions.begin() as session:
                service._event(session, "web.login_denied", "-", {"reason": reason, "source": "oidc"})
            raise HTTPException(status, detail={"error": "oidc_denied"})
        if error:
            deny("idp_error")
        try:
            identity = await provider.finish(code, state, request.cookies.get("wgoctopus_oidc"))
        except oidc_mod.OidcError as exc:
            deny(exc.code, 502 if exc.code in {"discovery_failed", "jwks_failed", "token_exchange_failed"} else 403)
        with sessions() as session:
            try:
                account = webauth.login_oidc(session, identity)
                session.commit()
            except webauth.WebAuthError:
                raise HTTPException(403, detail={"error": "oidc_denied"}) from None
            account_id = account.id
        token, _csrf = app_web_sessions.create(account_id, request.client.host if request.client else "")
        response = Response(status_code=303, headers={"Location": "/", "Cache-Control": "no-store"})
        response.set_cookie("wgoctopus_session", token, httponly=True, samesite="lax", path="/", secure=alert_settings.web_cookie_secure, max_age=alert_settings.web_session_ttl)
        response.delete_cookie("wgoctopus_oidc", path="/auth/oidc")
        return response

    @web_router.get("/auth/methods")
    def web_methods():
        return {"local": True, "oidc": oidc_get() is not None}

    @web_router.get("/auth/me")
    def web_me(request: Request):
        info = web_actor("viewer", request)
        return {"username": info.username, "role": info.role, "csrf_token": info.csrf, "source": info.source}

    @web_router.post("/auth/logout", status_code=204)
    def web_logout(request: Request, response: Response, info=Depends(require_web("viewer"))):
        app_web_sessions.revoke(request.cookies.get("wgoctopus_session"))
        with sessions.begin() as session:
            service._event(session, "web.logout", info.username, {})
        response.delete_cookie("wgoctopus_session", path="/", secure=alert_settings.web_cookie_secure, httponly=True, samesite="lax")
        return Response(status_code=204)

    def admin_actor(request: Request, authorization: str | None, x_csrf_token: str | None):
        """(web info or None, bearer token name or None): any valid API token, else an admin web session."""
        if authorization and authorization.startswith("Bearer "):
            name = api_tokens.authenticate(authorization[7:], token, sessions)
            if name:
                return None, name
        info = web_actor("admin", request)
        if request.method != "GET" and not webauth.check_csrf(info, x_csrf_token):
            raise HTTPException(403, detail={"error": "csrf"})
        return info, None

    def account_admin(request: Request, authorization: str | None = Header(default=None), x_csrf_token: str | None = Header(default=None)):
        return admin_actor(request, authorization, x_csrf_token)[0]

    def token_admin(request: Request, authorization: str | None = Header(default=None), x_csrf_token: str | None = Header(default=None)):
        info, bearer = admin_actor(request, authorization, x_csrf_token)
        return info.username if info else bearer

    def token_error(exc):
        status = {"invalid": 422, "conflict": 409, "too_many_tokens": 409, "last_token": 409, "not_found": 404}[exc.code]
        raise HTTPException(status, detail={"error": exc.code}) from None

    @web_router.get("/v1/api-tokens", dependencies=[Depends(token_admin)])
    def api_tokens_list(s: Session = Depends(db)):
        return api_tokens.list_tokens(s, token)

    @web_router.post("/v1/api-tokens", status_code=201)
    def api_token_create(body: dict, actor=Depends(token_admin), s: Session = Depends(db)):
        try:
            row, plaintext = api_tokens.create_token(s, body.get("name"), actor, body.get("expires_in_days"))
        except api_tokens.TokenError as exc: token_error(exc)
        return {**api_tokens.token_json(row), "token": plaintext}

    @web_router.delete("/v1/api-tokens/{token_id}")
    def api_token_revoke(token_id: int, actor=Depends(token_admin), s: Session = Depends(db)):
        try:
            return api_tokens.token_json(api_tokens.revoke_token(s, token_id, actor, token, allow_no_auth))
        except api_tokens.TokenError as exc: token_error(exc)

    def ssh_key_error(exc):
        status = {"invalid": 422, "invalid_key": 422, "conflict": 409, "too_many_keys": 409, "locked": 409,
                  "is_default": 409, "in_use": 409, "no_key_file": 409, "not_found": 404}[exc.code]
        raise HTTPException(status, detail={"error": exc.code}) from None

    def ssh_key_state():
        snap = alert_settings.snapshot()
        return {"id": snap.ssh_default_key_id, "locked": ssh_keys.default_locked(snap),
                "env_key_file_configured": bool(snap.ssh_key_file),
                "env_key_file_available": ssh_keys.env_file_available(snap)}

    @web_router.get("/v1/ssh-keys", dependencies=[Depends(token_admin)])
    def ssh_keys_list(s: Session = Depends(db)):
        return ssh_keys.list_keys(s, alert_settings.ssh_default_key_id)

    @web_router.get("/v1/ssh-keys/default", dependencies=[Depends(token_admin)])
    def ssh_keys_default():
        return ssh_key_state()

    @web_router.put("/v1/ssh-keys/default")
    def ssh_keys_set_default(body: dict, actor=Depends(token_admin)):
        key_id = body.get("id")
        if key_id is not None and (isinstance(key_id, bool) or not isinstance(key_id, int)):
            raise HTTPException(422, detail={"error": "invalid"})
        try:
            ssh_keys.set_default(alert_settings, key_id, actor)
        except ssh_keys.SshKeyError as exc: ssh_key_error(exc)
        return ssh_key_state()

    @web_router.post("/v1/ssh-keys", status_code=201)
    def ssh_key_create(body: dict, actor=Depends(token_admin), s: Session = Depends(db)):
        generate = body.get("generate")
        private_key = body.get("private_key")
        if generate is not None and not isinstance(generate, bool):
            raise HTTPException(422, detail={"error": "invalid"})
        if bool(generate) == (private_key is not None):  # exactly one of generate / private_key
            raise HTTPException(422, detail={"error": "invalid"})
        try:
            if generate:
                row = ssh_keys.generate_key(s, body.get("name"), actor, cipher)
            else:
                row = ssh_keys.import_key(s, body.get("name"), private_key, body.get("passphrase"), actor, cipher)
        except ssh_keys.SshKeyError as exc: ssh_key_error(exc)
        return ssh_keys.key_json(row, alert_settings.ssh_default_key_id)

    @web_router.post("/v1/ssh-keys/import-file", status_code=201)
    def ssh_key_import_file(body: dict, actor=Depends(token_admin), s: Session = Depends(db)):
        try:
            row = ssh_keys.import_env_file(s, body.get("name"), alert_settings.snapshot(), actor, cipher)
        except ssh_keys.SshKeyError as exc: ssh_key_error(exc)
        return ssh_keys.key_json(row, alert_settings.ssh_default_key_id)

    @web_router.delete("/v1/ssh-keys/{key_id}", status_code=204)
    def ssh_key_delete(key_id: int, actor=Depends(token_admin), s: Session = Depends(db)):
        try:
            ssh_keys.delete_key(s, key_id, actor, alert_settings.ssh_default_key_id)
        except ssh_keys.SshKeyError as exc: ssh_key_error(exc)
        return Response(status_code=204)

    def settings_error(exc):
        detail = {"error": exc.code, **({"message": exc.message} if exc.message else {})}
        raise HTTPException(exc.status, detail=detail) from None

    def has_api_access():
        return allow_no_auth or api_tokens.has_tokens(token, sessions)

    @web_router.get("/v1/settings", dependencies=[Depends(token_admin)])
    def settings_list():
        return settings_api.list_items(alert_settings)

    @web_router.get("/v1/settings/{key}", dependencies=[Depends(token_admin)])
    def settings_get(key: str):
        try:
            return settings_api.get_item(alert_settings, key)
        except settings_api.SettingError as exc: settings_error(exc)

    @web_router.put("/v1/settings/{key}")
    def settings_put(key: str, body: dict, actor=Depends(token_admin)):
        try:
            return settings_api.write(alert_settings, key, body.get("value"), actor, has_api_access)
        except settings_api.SettingError as exc: settings_error(exc)

    @web_router.delete("/v1/settings/{key}")
    def settings_delete(key: str, actor=Depends(token_admin)):
        try:
            return settings_api.revert(alert_settings, key, actor)
        except settings_api.SettingError as exc: settings_error(exc)

    @web_router.get("/v1/web-accounts", dependencies=[Depends(account_admin)])
    def web_accounts(s: Session = Depends(db)):
        return [account_json(a) for a in webauth.list_accounts(s)]

    @web_router.post("/v1/web-accounts", dependencies=[Depends(account_admin)], status_code=201)
    def web_account_create(body: dict, s: Session = Depends(db)):
        try:
            return account_json(webauth.create_account(s, body.get("username"), body.get("password"), body.get("role"), body.get("source", "local")))
        except webauth.WebAuthError as exc: web_error(exc)

    @web_router.patch("/v1/web-accounts/{username}")
    def web_account_patch(username: str, body: dict, info=Depends(account_admin), s: Session = Depends(db)):
        account = s.scalar(select(WebAccount).where(WebAccount.username == username.lower()))
        if not account: raise HTTPException(404, detail={"error": "not_found"})
        if info is not None and account.id == info.account_id and (
            body.get("role") is not None and body["role"] != "admin" or body.get("enabled") is False
        ):
            raise HTTPException(403, detail={"error": "self_account"})
        try:
            if body.get("password") is not None:
                if admin_password_locked(account.username): raise webauth.WebAuthError("password_locked_by_env")
                webauth.set_password(s, account, body["password"])
            if body.get("role") is not None: webauth.set_role(s, account, body["role"])
            if body.get("enabled") is not None: webauth.set_enabled(s, account, body["enabled"])
            if body.get("enabled") is False: app_web_sessions.revoke_account(account.id)
            return account_json(account)
        except webauth.WebAuthError as exc: web_error(exc)

    @web_router.delete("/v1/web-accounts/{username}", status_code=204)
    def web_account_delete(username: str, info=Depends(account_admin), s: Session = Depends(db)):
        account = s.scalar(select(WebAccount).where(WebAccount.username == username.lower()))
        if not account: raise HTTPException(404, detail={"error": "not_found"})
        if info is not None and account.id == info.account_id:
            raise HTTPException(403, detail={"error": "self_account"})
        try:
            webauth.delete_account(s, account)
            app_web_sessions.revoke_account(account.id)
        except webauth.WebAuthError as exc: web_error(exc)


    app.include_router(web_router)

    @app.get("/v1/bootstrap", dependencies=[Depends(auth)])
    def bootstrap_status():
        return {"configured": bool(alert_settings.bootstrap_file),
                "file": Path(alert_settings.bootstrap_file).name if alert_settings.bootstrap_file else None,
                "last_apply": app.state.bootstrap_last_apply}

    @app.post("/v1/bootstrap/apply", dependencies=[Depends(auth)])
    def bootstrap_apply(body: dict = Body(default={})):
        configured = alert_settings.bootstrap_file
        if body.keys() - {"dry_run", "document"} or not isinstance(body.get("dry_run", False), bool):
            raise HTTPException(422, detail={"error": "validation_error", "detail": ["/"]})
        if "document" in body:
            document = body["document"]
        elif configured:
            try: document = bootstrap.load_yaml(Path(configured).read_text())
            except OSError: raise HTTPException(422, detail={"error": "validation_error", "detail": ["/"]}) from None
        else:
            raise HTTPException(404, "bootstrap not configured")
        try:
            return bootstrap_run(document, body.get("dry_run", False))
        except bootstrap.BootstrapError as exc:
            return JSONResponse(status_code=422, content={"error": "validation_error", "detail": exc.errors})

    def bootstrap_run(document, dry_run):
        result = bootstrap.apply_bootstrap(sessions, document, crypto=cipher, dry_run=dry_run, live=alert_settings)
        report = {key: getattr(result, key) for key in ("created", "updated", "unchanged", "pruned", "warnings")}
        if not dry_run:
            with sessions() as session:
                affected = session.scalars(select(Node.id).where(Node.name.in_([*{r.get("node") for r in document.get("placements", [])}, *{r.get("hop") for r in document.get("hop_links", [])}]))).all()
                kick(session, affected)
            app.state.bootstrap_last_apply = {"at": time.time(), "ok": True, "summary": {k: sum(map(len, report[k].values())) for k in ("created", "updated", "unchanged", "pruned")}}
        return report

    def bootstrap_file_op(_s, dry_run):
        """UI variant: always applies the configured file (never a posted document)."""
        if not alert_settings.bootstrap_file:
            raise HTTPException(404, "bootstrap not configured")
        try: document = bootstrap.load_yaml(Path(alert_settings.bootstrap_file).read_text())
        except OSError: raise HTTPException(422, "bootstrap file is not readable") from None
        return bootstrap_run(document, dry_run)

    def metrics_auth(authorization: str | None = Header(default=None)):
        if not alert_settings.metrics_public:  # evaluated per request, so a stored change applies at once
            auth(authorization)

    @app.get("/metrics", response_class=Response)
    def metrics(s: Session = Depends(db), _auth=Depends(metrics_auth)):
        return Response(render_metrics(s, app.state.reconciler, settings=alert_settings, alerts=app.state.alerts, bot=app.state.telegram_bot, pull_server=app.state.pull_server, ssh_pool=getattr(app.state.reconciler, "ssh_pool", None)), media_type="text/plain; version=0.0.4; charset=utf-8")

    @app.get("/v1/alerts", dependencies=[Depends(auth)])
    def alerts_status():
        dispatcher = app.state.alerts
        return {"enabled": dispatcher is not None, "buttons_enabled": alert_settings.telegram_buttons_enabled, "failover_buttons": alert_settings.telegram_failover_buttons and alert_settings.alerts_enabled, "counters": dispatcher.counters() if dispatcher else {"sent": 0, "failed": 0, "dropped": 0, "pending": 0}}

    @app.get("/v1/pull", dependencies=[Depends(auth)])
    def pull_status():
        server = app.state.pull_server
        return {"enabled": bool(server), "listen": alert_settings.pull_listen or None if server else None,
                "host_key_fingerprint": server.host_key_fingerprint if server else None,
                "connected_node_ids": server.connected_node_ids() if server else [],
                "counters": server.counters if server else {"connections_ok": 0, "connections_denied": 0}}

    @app.post("/v1/alerts/test", status_code=202, dependencies=[Depends(auth)])
    async def alert_test():
        if app.state.alerts is None:
            raise HTTPException(409, "alerts disabled")
        try:
            await app.state.alerts.send_test()
        except NotifyError:
            raise HTTPException(502, "notification failed") from None
        return {"sent": True}

    def kick(session, node_ids):
        reconciler_obj = app.state.reconciler
        if reconciler_obj:
            for ident in set(node_ids):
                reconciler_obj.kick(ident)

    def kick_for_failover(instance_id, node_id):
        with sessions() as session:
            hop_ids = session.scalars(select(HopLink.hop_id).where(HopLink.instance_id == instance_id)).all()
            kick(session, [node_id, *hop_ids])

    def proposal_json(p):
        return {key: getattr(p, key) for key in ("id", "instance_id", "hop_id", "from_node_id", "to_node_id", "state", "mode_at_creation", "reason", "created_at", "expires_at", "decided_at", "decided_by", "error")}

    @app.get("/v1/failover", dependencies=[Depends(auth)])
    def failover_settings():
        view = failover_settings_view()
        return {key: view[key] for key in (*failover_keys, "enabled")}

    @app.get("/v1/failovers", dependencies=[Depends(auth)])
    def list_failovers(state: str | None = Query(None, pattern="^(pending|executed|rejected|expired|cancelled|failed)$"), instance_id: int | None = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), s: Session = Depends(db)):
        query = select(FailoverProposal)
        if state is not None: query = query.where(FailoverProposal.state == state)
        if instance_id is not None: query = query.where(FailoverProposal.instance_id == instance_id)
        return [proposal_json(p) for p in s.scalars(query.order_by(FailoverProposal.id.desc()).limit(limit).offset(offset)).all()]

    @app.get("/v1/failovers/{ident}", dependencies=[Depends(auth)])
    def get_failover(ident: int, s: Session = Depends(db)):
        p = s.get(FailoverProposal, ident)
        if not p: raise HTTPException(404, "not_found")
        return proposal_json(p)

    def failover_op(_s, ident, action, by, actor):
        if not app.state.failover: raise HTTPException(409, "disabled")
        try: return proposal_json(getattr(app.state.failover, action)(ident, by=by, actor=actor))
        except FailoverError as exc:
            raise HTTPException(404 if exc.code == "not_found" else 409, exc.code) from None

    def decide(ident, action, decision):
        if not app.state.failover: raise HTTPException(409, "disabled")
        by, actor = decision.get("by", "api"), decision.get("actor")
        if by not in {"api", "telegram"} or (actor is not None and (not isinstance(actor, str) or len(actor) > 64)):
            raise HTTPException(422, "invalid decision")
        return failover_op(None, ident, action, by, actor)

    def failovers_page(s, state, limit, offset, q=None, sort="id", direction="desc"):
        instance = aliased(Instance)
        old_node = aliased(Node)
        new_node = aliased(Node)
        query = (select(FailoverProposal)
                 .outerjoin(instance, FailoverProposal.instance_id == instance.id)
                 .outerjoin(old_node, FailoverProposal.from_node_id == old_node.id)
                 .outerjoin(new_node, FailoverProposal.to_node_id == new_node.id))
        if state:
            query = query.where(FailoverProposal.state == state)
        if q:
            like = f"%{q}%"
            query = query.where(or_(
                cast(FailoverProposal.id, String).ilike(like),
                FailoverProposal.state.ilike(like),
                FailoverProposal.decided_by.ilike(like),
                FailoverProposal.error.ilike(like),
                instance.name.ilike(like),
                old_node.name.ilike(like),
                new_node.name.ilike(like),
            ))
        total = s.scalar(select(func.count()).select_from(query.subquery()))
        # Sort on the real column, before LIMIT/OFFSET, with the id as a deterministic tie-breaker.
        columns = {
            "id": (FailoverProposal.id,),
            "instance": (instance.name,),
            "from_to": (old_node.name, new_node.name),
            "state": (FailoverProposal.state,),
            "created": (FailoverProposal.created_at,),
            "decided": (FailoverProposal.decided_at,),
            "by": (FailoverProposal.decided_by,),
            "error": (FailoverProposal.error,),
        }
        descending = direction == "desc"
        order = [(column.desc() if descending else column.asc()) for column in columns.get(sort, columns["id"])]
        if columns.get(sort) != columns["id"]:
            order.append(FailoverProposal.id.desc() if descending else FailoverProposal.id.asc())
        names = dict(s.execute(select(Node.id, Node.name)).all())
        inst_names = dict(s.execute(select(Instance.id, Instance.name)).all())
        rows = [dict(proposal_json(p), instance=inst_names.get(p.instance_id, p.instance_id), hop=names.get(p.hop_id, p.hop_id), from_node=names.get(p.from_node_id, p.from_node_id), to_node=names.get(p.to_node_id, p.to_node_id)) for p in s.scalars(query.order_by(*order).limit(limit).offset(offset))]
        return rows, total

    def failover_info():
        return failover_settings_view() | {"active": app.state.failover is not None}

    @app.post("/v1/failovers/{ident}/confirm", dependencies=[Depends(auth)])
    def confirm_failover(ident: int, decision: dict | None = Body(None)): return decide(ident, "confirm", decision or {})

    @app.post("/v1/failovers/{ident}/reject", dependencies=[Depends(auth)])
    def reject_failover(ident: int, decision: dict | None = Body(None)): return decide(ident, "reject", decision or {})

    def placed_nodes(session, instance_id):
        return session.scalars(select(Placement.node_id).where(Placement.instance_id == instance_id)).all()

    def inst(i, session):
        peers = session.scalar(select(func.count(Peer.id)).where(Peer.instance_id == i.id, ordinary_peer()))
        placements = session.scalars(select(Placement).where(Placement.instance_id == i.id)).all()
        return dict(id=i.id, name=i.name, listen_port=i.listen_port, address=i.address, public_key=i.public_key,
                    obfuscation={**{k:v for k,v in i.obfuscation.items() if k != "header_protection_key"},
                                 **({"header_protection_key_set": True} if i.obfuscation.get("header_protection_key") else {})},
                    mtu=i.mtu, awg_version=i.awg_version, egress_interface=i.egress_interface, snat_ip=i.snat_ip,
                    endpoint_host=i.endpoint_host, client_dns=i.client_dns,
                    client_keepalive=i.client_keepalive, client_allowed_ips=i.client_allowed_ips,
                     placements=[dict(node_id=p.node_id, role=p.role, weight=p.weight, bind_ip=p.bind_ip) for p in placements],
                     active_node_id=next((p.node_id for p in placements if p.role == "active"), None), peer_count=peers,
                    created_at=i.created_at)

    def close_ssh(ident):
        pool = getattr(app.state.reconciler, "ssh_pool", None)
        if pool is not None:
            pool.request_close(ident)

    def ssh_connection(ident):
        pool = getattr(app.state.reconciler, "ssh_pool", None)
        state = pool.snapshot().get(ident) if pool is not None else None
        return None if state is None else dict(
            state=state.state, connected_since=state.connected_since, last_ok_at=state.last_ok_at,
            last_error=state.last_error, reconnect_count=state.reconnect_count,
            consecutive_failures=state.consecutive_failures)

    def address_json(a):
        return dict(id=a.id,node_id=a.node_id,address=a.address,prefix_len=a.prefix_len,interface=a.interface,mode=a.mode,
                    gateway=a.gateway,source=a.source,state=a.state,note=a.note,created_at=a.created_at)

    def node(n, session):
        rev=session.get(NodeRevision,n.id); obs=session.get(NodeObserved,n.id)
        status=(app.state.reconciler.status().get(n.id) if app.state.reconciler else None)
        return dict(**backend_details(n),id=n.id,name=n.name,ssh_host=n.ssh_host,ssh_port=n.ssh_port,ssh_user=n.ssh_user,
                    ssh_public_key=n.ssh_public_key,
                    ssh_private_key_set=bool(n.ssh_private_key_enc), ssh_password_set=bool(n.ssh_password_enc),
                    ssh_key_id=n.ssh_key_id,
                    mgmt_mode=n.mgmt_mode,agent_port=n.agent_port,egress_interface=n.egress_interface,snat_ip=n.snat_ip,
                    addresses=[address_json(a) for a in n.addresses],
                    protected=n.protected, provision=n.provision_options,
                    agent_version=n.agent_version, agent_image_id=n.agent_image_id,
                    pull_public_key=n.pull_public_key, pull_connected=bool(app.state.pull_server and app.state.pull_server.is_connected(n.id)),
                     enabled=n.enabled,kind=n.kind,wan_interface=n.wan_interface,hop_ip=n.hop_ip,backend_ip=n.backend_ip,
                    desired_revision=rev.desired_revision if rev else None,
                    pinned=n.pinned, ssh_connection=ssh_connection(n.id),
                     connection=("auth_failed" if obs and obs.last_error == "unauthorized" else
                                 "online" if obs and obs.healthy is True else
                                 "offline" if obs and obs.healthy is False else "unknown"),
                     last_seen_at=obs.last_seen_at if obs else None,
                    observed=dict(last_seen_at=obs.last_seen_at,applied_revision=obs.applied_revision,healthy=obs.healthy,last_error=obs.last_error) if obs else None,
                    reconciler=dict(state=status.state.value,last_attempt_at=status.last_attempt_at,next_attempt_at=status.next_attempt_at,
                                    consecutive_failures=status.consecutive_failures,last_outcome=status.last_outcome.status.value if status.last_outcome else None) if status else None)

    def peer(p):
        return dict(id=p.id,instance_id=p.instance_id,name=p.name,public_key=p.public_key,allowed_ip=p.allowed_ip,
                    enabled=p.enabled,owner=p.owner,created_at=p.created_at,has_private_key=bool(p.private_key_enc))

    @app.exception_handler(ValueError)
    async def value_error(_, exc):
        detail = str(exc)
        unknown = detail.startswith("unknown ")
        conflict = "no placement" in detail or isinstance(exc, service.AddressConflict)
        return JSONResponse(status_code=404 if unknown else 409 if conflict else 422,
                            content={"error":"not_found" if unknown else "conflict" if conflict else "validation_error","detail":detail})

    @app.exception_handler(HTTPException)
    async def http_error(_, exc):
        code = "not_found" if exc.status_code == 404 else "conflict" if exc.status_code == 409 else "unauthorized" if exc.status_code == 401 else "error"
        return JSONResponse(status_code=exc.status_code, content={"error":code,"detail":exc.detail}, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def request_validation_error(_: Request, exc: RequestValidationError):
        errors = exc.errors()
        for error in errors:
            if any(field in error.get("loc", ()) for field in
                   ("pull_public_key", "ssh_private_key", "ssh_password")):
                error.pop("input", None)
        return JSONResponse(status_code=422, content={"error":"validation_error","detail":jsonable_encoder(errors)})

    @app.exception_handler(IntegrityError)
    async def integrity_error(_, exc):
        return JSONResponse(status_code=409,content={"error":"conflict","detail":"resource conflicts with existing state"})

    @app.get("/livez")
    def live(): return {"status":"ok"}

    @app.get("/healthz")
    def health(): return {"status":"ok"}

    def readiness_probe():
        """Database access plus an encryption round-trip; shared with the dashboard strip."""
        try:
            with sessions() as s: s.execute(select(1))
            cipher.decrypt(cipher.encrypt("ready"))
            return True
        except Exception:
            return False

    @app.get("/readyz")
    def ready():
        probe = getattr(app.state, "readiness_probe", None) or readiness_probe
        if not probe(): raise HTTPException(503,"not ready")
        return {"status":"ready"}

    @app.post("/v1/instances", dependencies=[Depends(auth)], status_code=201)
    def create_instance(body: InstanceIn, s: Session=Depends(db)):
        try:
            awg_version = body.awg_version or (
                "3.1" if body.obfuscation is not None and any(key in body.obfuscation for key in (
                    "header_protection_key", "content_padding_addition", "rekey_after_time",
                    "rekey_timeout", "reject_after_time", "keepalive_timeout",
                    "max_handshake_attempts", "random_trailers", "disable_cookies",
                )) else "2.0" if body.obfuscation is not None else "3.1"
            )
            instance = service.create_instance(s, body.name, body.listen_port, body.address,
                obfuscation=body.obfuscation, mtu=body.mtu, cps_profile=body.cps_profile,
                intensity=body.intensity, egress_interface=body.egress_interface,
                snat_ip=body.snat_ip, endpoint_host=body.endpoint_host, client_dns=body.client_dns,
                client_keepalive=body.client_keepalive, client_allowed_ips=body.client_allowed_ips,
                crypto=cipher, awg_version=awg_version)
        except ValueError:
            raise HTTPException(422, "invalid instance parameters") from None
        return inst(instance, s)

    @app.post("/v1/instances/import", dependencies=[Depends(auth)], status_code=201)
    async def import_instance(request: Request, s: Session = Depends(db)):
        from .importer import ImportFailure, parse_server_conf, validate_parsed
        try:
            if request.headers.get("content-type", "").startswith("multipart/form-data"):
                from starlette.formparsers import MultiPartException, MultiPartParser

                max_body = 262_144 + 16_384
                if int(request.headers.get("content-length", "0") or 0) > max_body:
                    raise HTTPException(413, "request body exceeds the upload limit")
                received = 0

                async def bounded_stream():
                    nonlocal received
                    async for chunk in request.stream():
                        received += len(chunk)
                        if received > max_body:
                            raise MultiPartException("request body exceeds the upload limit")
                        yield chunk

                try:
                    form = await MultiPartParser(
                        request.headers, bounded_stream(), max_files=1, max_fields=8
                    ).parse()
                except MultiPartException:
                    raise HTTPException(413, "request body exceeds the upload limit") from None
                try:
                    upload = form.get("file") or form.get("config")
                    raw = await upload.read(262_145) if hasattr(upload, "read") else str(upload or "").encode()
                    if len(raw) > 262_144:
                        raise HTTPException(413, "configuration file exceeds 256 KiB")
                    body = InstanceImportIn.model_validate({
                        "name": form.get("name"), "config": raw.decode("utf-8"),
                        "endpoint_host": form.get("endpoint_host"), "address": form.get("address"),
                    })
                finally:
                    await form.close()
            else:
                body = InstanceImportIn.model_validate(await request.json())
            parsed = parse_server_conf(body.config)
            if body.address:
                parsed.address = body.address
            problems = validate_parsed(parsed)
            if problems:
                raise ImportFailure("INVALID_CONFIG")
            instance = service.create_instance(
                s, body.name, parsed.listen_port, parsed.address,
                private_key=parsed.private_key, obfuscation=service.complete_import_obfuscation(
                    parsed.obfuscation, parsed.mtu, parsed.awg_version
                ) or None,
                mtu=parsed.mtu, endpoint_host=body.endpoint_host or parsed.endpoint_host,
                client_dns=", ".join(parsed.client_dns) if parsed.client_dns else None,
                client_keepalive=parsed.client_keepalive,
                client_allowed_ips=", ".join(parsed.client_allowed_ips) if parsed.client_allowed_ips else None,
                crypto=cipher, awg_version=parsed.awg_version,
            )
            for peer in parsed.peers:
                service.import_peer(s, instance.id, peer.name, public_key=peer.public_key,
                                    private_key=peer.private_key, preshared_key=peer.preshared_key,
                                    allowed_ip=peer.allowed_ip, enabled=peer.enabled,
                                    owner=peer.owner, crypto=cipher)
        except HTTPException:
            raise
        except (ImportFailure, ValueError, UnicodeDecodeError):
            raise HTTPException(422, "invalid server configuration") from None
        except IntegrityError:
            s.rollback()
            raise HTTPException(409, "instance conflicts with existing data") from None
        response = inst(instance, s)
        response["warnings"] = [dict(code=warning.code, count=warning.count) for warning in parsed.warnings]
        return response

    @app.post("/v1/awg/generate", dependencies=[Depends(auth)])
    def generate_awg(body: AwgGenerateIn):
        from .awgparams import generate_obfuscation, validate_obfuscation
        mtu = body.mtu or (1280 if body.awg_version in ("3.0", "3.1") else 1500)
        fixed_s = {f"s{i}": getattr(body, f"s{i}") for i in range(1, 5) if getattr(body, f"s{i}") is not None}
        values = generate_obfuscation(
            body.awg_version, mtu, body.intensity, mode=body.mode, junk_level=body.junk_level,
            size_class=body.size_class, fixed_s=fixed_s, narrow_h=body.narrow_h,
            header_protection=body.header_protection, content_padding=body.content_padding,
            random_timings=body.random_timings, random_trailers=body.random_trailers,
            disable_cookies=body.disable_cookies, disable_h=body.disable_h, unite_s=body.unite_s,
        )
        if body.mimic_profile != "none":
            from .awgcps import generate_cps
            values.update(generate_cps(body.mimic_profile, mtu=mtu, intensity=body.intensity, host=body.mimic_host))
        errors = validate_obfuscation(values, mtu=mtu, version=body.awg_version)
        from .awgcps import validate_cps_chain
        errors += validate_cps_chain({f"i{i}": values.get(f"i{i}", "") for i in range(1, 6)})
        warnings = []
        collision_errors = [error for error in errors if "S collision" in error or "padded S sizes overlap" in error]
        if body.awg_version in ("2.0", "3.0", "3.1") and collision_errors:
            warnings.append("s1-s4: specified S values collide; adjust them to avoid packet size collisions")
            errors = [error for error in errors if error not in collision_errors]
        if body.random_trailers is True and body.awg_version != "3.1":
            warnings.append(f"random_trailers: not supported by AWG {body.awg_version}; requested setting was omitted")
        if values.get("random_trailers") and any(
            int(values[f"h{i}"].split("-")[-1]) - int(values[f"h{i}"].split("-")[0]) > 10_000
            for i in range(1, 4)
        ):
            warnings.append("random_trailers: h1-h3 ranges wider than 10000 may cause packet loss; use narrow H ranges")
        if ((body.random_trailers is not None or body.disable_cookies)
                and values.get("random_trailers", False) != values.get("disable_cookies", False)):
            warnings.append("random_trailers and disable_cookies are usually enabled together")
        findings = [{"severity": level, "level": level, "field": e.split(":", 1)[0] if ":" in e else "", "message": e}
                    for level, messages in (("error", errors), ("warning", warnings)) for e in messages]
        return {"obfuscation": values, "findings": findings}

    @app.post("/v1/awg/validate", dependencies=[Depends(auth)])
    def validate_awg(body: AwgValidateIn):
        from .awgparams import validate_obfuscation
        if not isinstance(body.obfuscation, dict) or any(
            not isinstance(key, str) or not isinstance(value, (str, int, bool))
            for key, value in body.obfuscation.items()
        ):
            return JSONResponse(status_code=422, content={"findings": [{"severity": "error", "level": "error", "field": "obfuscation", "message": "obfuscation must be an object of scalar values"}]})
        errors = validate_obfuscation(
            body.obfuscation, mtu=body.mtu, version=body.awg_version
        )
        collision_errors = [error for error in errors if "S collision" in error or "padded S sizes overlap" in error]
        warnings = []
        if body.awg_version in ("2.0", "3.0", "3.1") and collision_errors:
            warnings.append("s1-s4: S values collide; adjust them to avoid packet size collisions")
            errors = [error for error in errors if error not in collision_errors]
        from .awgcps import validate_cps_chain
        chain = {f"i{i}": body.obfuscation.get(f"i{i}", "") for i in range(1, 6)}
        for key, value in chain.items():
            if not isinstance(value, str):
                errors.append(f"{key}: must be a string")
        errors += validate_cps_chain({key: value for key, value in chain.items() if isinstance(value, str)})
        findings = [{"severity": "error", "level": "error", "field": e.split(":", 1)[0] if ":" in e else "", "message": e} for e in errors]
        findings.extend({"severity": "warning", "level": "warning", "field": "s1-s4", "message": warning} for warning in warnings)
        if ("random_trailers" in body.obfuscation and "disable_cookies" in body.obfuscation
                and body.obfuscation["random_trailers"] != body.obfuscation["disable_cookies"]):
            findings.append({"severity": "warning", "level": "warning", "field": "random_trailers", "message": "random_trailers and disable_cookies are usually enabled together"})
        if body.obfuscation.get("random_trailers") and any(
            isinstance(body.obfuscation.get(f"h{i}"), str)
            and len(parts := body.obfuscation[f"h{i}"].split("-")) in (1, 2)
            and all(part.isdigit() for part in parts)
            and int(parts[-1]) - int(parts[0]) > 10_000
            for i in range(1, 4)
        ):
            findings.append({"severity": "warning", "level": "warning", "field": "random_trailers",
                             "message": "random_trailers: h1-h3 ranges wider than 10000 may cause packet loss; use narrow H ranges"})
        return {"findings": findings}

    @app.patch("/v1/instances/{ident}/obfuscation", dependencies=[Depends(auth)])
    def patch_obfuscation(ident: int, body: InstanceObfuscationPatch, s: Session = Depends(db)):
        if not body.confirm_break_clients:
            raise HTTPException(409, "confirm_break_clients is required; connected clients will lose connectivity")
        instance = s.get(Instance, ident)
        if not instance:
            raise HTTPException(404, "unknown instance")
        from .awgparams import generate_obfuscation, validate_obfuscation
        awg_version = body.awg_version or instance.awg_version
        mtu = body.mtu or instance.mtu or (1280 if awg_version in ("3.0", "3.1") else 1500)
        mtu_changed = mtu != instance.mtu
        values = body.obfuscation or generate_obfuscation(awg_version, mtu, body.intensity)
        if body.obfuscation is not None:
            # GET /v1/instances masks header_protection_key (it returns only the
            # `header_protection_key_set` flag). A GET→PATCH round-trip must
            # preserve the existing key and drop the GET-only flag; otherwise the
            # key is silently wiped and every client's handshake breaks.
            values = {k: v for k, v in values.items() if k != "header_protection_key_set"}
            if "header_protection_key" not in values and instance.obfuscation.get("header_protection_key"):
                values["header_protection_key"] = instance.obfuscation["header_protection_key"]
        errors = validate_obfuscation(values, mtu=mtu, version=awg_version)
        from .awgcps import validate_cps_chain
        errors += validate_cps_chain({k: v for k, v in values.items() if k in {f"i{i}" for i in range(1, 6)}})
        if errors:
            raise HTTPException(422, "invalid obfuscation parameters")
        instance.obfuscation = values
        instance.awg_version = awg_version
        instance.mtu = mtu
        nodes = placed_nodes(s, ident)
        s.flush()
        for node_id in nodes:
            service.bump_revision(s, node_id, cipher)
        service._event(s, "instance.obfuscation.updated", str(ident), {"awg_version": awg_version})
        if mtu_changed:
            service._bump_probe_runners(s, instance_id=ident, crypto=cipher)
        kick(s, nodes)
        return inst(instance, s)

    @app.get("/v1/instances", dependencies=[Depends(auth)])
    def list_instances(s: Session=Depends(db)): return [inst(i,s) for i in s.scalars(select(Instance)).all()]

    @app.get("/v1/instances/{ident}", dependencies=[Depends(auth)])
    def get_instance(ident:int,s:Session=Depends(db)):
        i=s.get(Instance,ident)
        if not i: raise HTTPException(404,"unknown instance")
        return inst(i,s)

    @app.patch("/v1/instances/{ident}",dependencies=[Depends(auth)])
    def patch_instance(ident:int, body:InstancePatch, s:Session=Depends(db)):
        i=s.get(Instance,ident)
        if not i: raise HTTPException(404,"unknown instance")
        changes = body.model_dump(exclude_unset=True)
        for key, validator in (("endpoint_host", lambda v: service.check_endpoint_host(s, ident, v)),
                               ("client_dns", service.validate_client_dns),
                               ("client_allowed_ips", service.validate_client_allowed_ips)):
            if key in changes:
                try: changes[key] = validator(changes[key])
                except ValueError as exc: raise HTTPException(422, str(exc)) from None
        if changes.get("snat_ip"): service.check_instance_snat(s, ident, changes["snat_ip"])
        for k,v in changes.items(): setattr(i,k,v)
        nodes=placed_nodes(s,ident); s.flush()
        if {"listen_port", "mtu", "egress_interface", "snat_ip"} & changes.keys():
            for n in nodes: service.bump_revision(s,n,cipher)
        if "listen_port" in changes: service._bump_hops(s,ident,cipher)
        if {"listen_port", "mtu"} & changes.keys(): service._bump_probe_runners(s,instance_id=ident,crypto=cipher)
        kick(s,nodes); return inst(i,s)

    @app.delete("/v1/instances/{ident}",dependencies=[Depends(auth)],status_code=204)
    def delete_instance(ident:int,s:Session=Depends(db)):
        i=s.get(Instance,ident)
        if not i: raise HTTPException(404,"unknown instance")
        if s.scalar(select(Peer.id).where(Peer.instance_id==ident)) or s.scalar(select(Placement.id).where(Placement.instance_id==ident)): raise HTTPException(409,"instance has peers or placements")
        s.delete(i); return Response(status_code=204)

    @app.put("/v1/instances/{ident}/placements/{node_id}",dependencies=[Depends(auth)])
    def put_placement(ident:int,node_id:int,body:PlacementIn,s:Session=Depends(db)):
        supplied_bind = "bind_ip" in body.model_fields_set
        values = body.model_dump()
        if not s.get(Instance, ident): raise HTTPException(404, "unknown instance")
        if not s.get(Node, node_id): raise HTTPException(404, "unknown node")
        p = s.scalar(select(Placement).where(Placement.instance_id == ident, Placement.node_id == node_id))
        try:
            if p is None:
                p = service.place(s, ident, node_id, values["role"], values["weight"], cipher, bind_ip=values["bind_ip"])
                changed = True
                bind_changed = False
            else:
                if supplied_bind:
                    service.validate_placement_bind(s, node_id, values["bind_ip"])
                if values["role"] == "active":
                    require_instance_backend(s, ident, s.get(Node, node_id),
                                             values["bind_ip"] if supplied_bind else p.bind_ip)
                changed = (p.role, p.weight) != (values["role"], values["weight"])
                if changed:
                    p.role, p.weight = values["role"], values["weight"]
                    s.flush()
                bind_changed = supplied_bind and service.set_placement_bind(
                    s, ident, node_id, values["bind_ip"], cipher, actor="api")
                if changed and not bind_changed:
                    service.bump_revision(s, node_id, cipher)
                    service._bump_hops(s, ident, cipher)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        if changed or bind_changed:
            hop_ids = s.scalars(select(HopLink.hop_id).where(HopLink.instance_id == ident)).all()
            kick(s, [node_id, *hop_ids])
        return dict(instance_id=ident, node_id=node_id, role=p.role, weight=p.weight, bind_ip=p.bind_ip)

    @app.delete("/v1/instances/{ident}/placements/{node_id}",dependencies=[Depends(auth)],status_code=204)
    def del_placement(ident:int,node_id:int,s:Session=Depends(db)):
        p=s.scalar(select(Placement).where(Placement.instance_id==ident,Placement.node_id==node_id))
        if not p: raise HTTPException(404,"unknown placement")
        instance_id=p.instance_id
        s.delete(p); s.flush(); service.bump_revision(s,node_id,cipher)
        service._bump_hops(s,instance_id,cipher)
        kick(s,[node_id]); return Response(status_code=204)

    def valid_options(options):
        try:
            return validate_options(options)
        except ProvisionError as exc:
            raise HTTPException(422, {"error": "validation_error", "detail": str(exc)}) from None

    def job_or_404(ident):
        view = app.state.provision.job_view(ident)
        if view is None: raise HTTPException(404, "unknown job")
        return view

    @app.post("/v1/nodes/{ident}/provision",dependencies=[Depends(auth)],status_code=202)
    async def start_provision(ident:int,body:ProvisionIn=Body(default=ProvisionIn()),s:Session=Depends(db)):
        if getattr(app.state, "observation_only", False):
            raise HTTPException(409, "provisioning disabled in observation-only mode")
        n=s.get(Node,ident)
        if not n: raise HTTPException(404,"unknown node")
        options={**{k: v for k, v in (n.provision_options or {}).items()
                   if k != "approved_host_fingerprint"}, **valid_options(body.options)}
        options.setdefault("method", "docker")
        if body.harden is not None:
            options["harden"] = body.harden
        if body.ssh_password is not None:
            n.ssh_password_enc = cipher.encrypt(body.ssh_password) if body.ssh_password else None
        options.pop("auto",None)
        try:
            options = agent_images.resolve_delivery_options(s, options, alert_settings)
            job_id=app.state.provision.create_job(ident,options,confirm_protected=body.confirm_protected)
        except ProvisionError as exc:
            message=str(exc)
            code="confirmation_required" if "confirmation" in message else "conflict"
            raise HTTPException(409,{"error":code,"detail":message}) from None
        app.state.provision.run_in_background(job_id)
        return {"job_id":job_id}

    @app.get("/v1/agent-images", dependencies=[Depends(auth)])
    def list_agent_images(s: Session = Depends(db)):
        return [agent_images.image_json(item) for item in s.scalars(
            select(AgentImage).order_by(AgentImage.created_at.desc())
        )]

    @app.post("/v1/agent-images", dependencies=[Depends(auth)], status_code=201)
    async def upload_agent_image(
        archive: UploadFile = File(...), version: str = Form(...),
        image_ref: str = Form(...), expected_image_id: str = Form(...),
        s: Session = Depends(db),
    ):
        try:
            with sessions.begin() as session:
                item = await agent_images.save_upload(
                    session, archive, alert_settings, version=version,
                    image_ref=image_ref, expected_image_id=expected_image_id,
                )
                session.flush()
                result = agent_images.image_json(item)
        except ValueError as exc:
            raise HTTPException(422, {"error": "validation_error", "detail": str(exc)}) from None
        return result

    @app.post("/v1/agent-images/{ident}/activate", dependencies=[Depends(auth)])
    def activate_agent_image(ident: str, s: Session = Depends(db)):
        items = s.scalars(select(AgentImage)).all()
        selected = next((item for item in items if item.id == ident), None)
        if selected is None:
            raise HTTPException(404, "unknown agent image")
        for item in items:
            item.active = item.id == ident
        return agent_images.image_json(selected)

    @app.delete("/v1/agent-images/{ident}", dependencies=[Depends(auth)], status_code=204)
    def delete_agent_image(ident: str, s: Session = Depends(db)):
        item = s.get(AgentImage, ident)
        if item is None:
            raise HTTPException(404, "unknown agent image")
        if agent_images.is_in_use(s, ident):
            raise HTTPException(409, {"error": "conflict", "detail": "agent image is used by a running provision job"})
        path = agent_images.image_path(item, alert_settings)
        active = item.active
        s.delete(item)
        s.flush()
        if active:
            replacement = s.scalar(select(AgentImage).order_by(AgentImage.created_at.desc()).limit(1))
            if replacement:
                replacement.active = True
        path.unlink(missing_ok=True)
        return Response(status_code=204)

    @app.get("/v1/provision/jobs",dependencies=[Depends(auth)])
    def list_provision_jobs(node_id:int|None=None,limit:int=Query(default=50,ge=1,le=500)):
        return app.state.provision.list_jobs(node_id,limit)

    @app.get("/v1/provision/jobs/{ident}",dependencies=[Depends(auth)])
    def get_provision_job(ident:int): return job_or_404(ident)

    @app.post("/v1/provision/jobs/{ident}/cancel",dependencies=[Depends(auth)],status_code=202)
    def cancel_provision_job(ident:int):
        job_or_404(ident)
        if not app.state.provision.cancel(ident): raise HTTPException(409,{"error":"not_running","detail":"job is not running"})
        return {"cancelled":True}

    @app.post("/v1/nodes",dependencies=[Depends(auth)],status_code=201)
    def create_node(body:NodeIn,s:Session=Depends(db)):
        if body.ssh_key_id is not None and s.get(SshKey, body.ssh_key_id) is None: raise HTTPException(422, "unknown ssh_key_id")
        n=service.create_node(s,body.name,body.ssh_host or "-",body.ssh_user or "pull",ssh_port=body.ssh_port,mgmt_mode=body.mgmt_mode,agent_port=body.agent_port,agent_token=body.agent_token,egress_interface=body.egress_interface,snat_ip=body.snat_ip,enabled=body.enabled,kind=body.kind,wan_interface=body.wan_interface,hop_ip=body.hop_ip,backend_ip=body.backend_ip,pull_public_key=body.pull_public_key,ssh_private_key=body.ssh_private_key,ssh_public_key=body.ssh_public_key,ssh_password=body.ssh_password,protected=body.protected,provision_options=valid_options(body.provision) if body.provision is not None else None,crypto=cipher,ssh_key_id=body.ssh_key_id,addresses=[a.model_dump() for a in body.addresses] if body.addresses else None)
        return node(n,s)

    @app.get("/v1/nodes",dependencies=[Depends(auth)])
    def list_nodes(s:Session=Depends(db)): return [node(n,s) for n in s.scalars(select(Node)).all()]

    @app.get("/v1/nodes/{ident}",dependencies=[Depends(auth)])
    def get_node(ident:int,s:Session=Depends(db)):
        n=s.get(Node,ident)
        if not n: raise HTTPException(404,"unknown node")
        return node(n,s)
    @app.get("/v1/nodes/{ident}/addresses", dependencies=[Depends(auth)])
    def list_node_addresses(ident: int, s: Session = Depends(db)):
        n = s.get(Node, ident)
        if not n: raise HTTPException(404, "unknown node")
        return [address_json(a) for a in n.addresses]

    @app.post("/v1/nodes/{ident}/addresses", dependencies=[Depends(auth)], status_code=201)
    def add_node_address(ident: int, body: AddressIn, s: Session = Depends(db)):
        return address_json(service.add_node_address(s, ident, body.model_dump(), actor="api"))

    @app.post("/v1/nodes/{ident}/addresses/scan", dependencies=[Depends(auth)])
    async def scan_node_addresses(ident: int, s: Session = Depends(db)):
        """Re-scan the node over SSH (no host changes); updates row states, lists unregistered addresses."""
        if not s.get(Node, ident): raise HTTPException(404, "unknown node")
        s.rollback()
        try:
            report = await app.state.provision.scan_addresses(ident)
        except Exception as exc:
            raise HTTPException(502, {"error": "scan_failed", "detail": str(exc)[:300] or type(exc).__name__}) from None
        s.expire_all()
        return dict(report, addresses=[address_json(a) for a in s.get(Node, ident).addresses])

    @app.patch("/v1/nodes/{ident}/addresses/{address_id}", dependencies=[Depends(auth)])
    def patch_node_address(ident: int, address_id: int, body: AddressPatch, s: Session = Depends(db)):
        return address_json(service.update_node_address(s, ident, address_id, body.model_dump(exclude_unset=True), actor="api"))

    @app.delete("/v1/nodes/{ident}/addresses/{address_id}", dependencies=[Depends(auth)], status_code=204)
    def delete_node_address(ident: int, address_id: int, s: Session = Depends(db)):
        service.delete_node_address(s, ident, address_id, actor="api")
        return Response(status_code=204)

    @app.get("/v1/nodes/{ident}/revisions", dependencies=[Depends(auth)])
    def list_node_revisions(ident: int, s: Session = Depends(db)):
        if not s.get(Node, ident):
            raise HTTPException(404, "unknown node")
        ensure_revision_snapshot(s, ident, cipher, keep=alert_settings.revision_history_keep)
        entries = s.scalars(
            select(NodeRevisionHistory)
            .where(NodeRevisionHistory.node_id == ident)
            .order_by(NodeRevisionHistory.revision.desc())
        ).all()
        return [{
            "revision": item.revision, "checksum": item.checksum,
            "created_at": item.created_at, "actor": item.actor,
            "reason": item.reason, "summary": item.summary,
        } for item in entries]

    @app.get("/v1/nodes/{ident}/revisions/diff", dependencies=[Depends(auth)])
    def diff_node_revisions(
        ident: int, before: int = Query(ge=0), after: int = Query(ge=0),
        s: Session = Depends(db),
    ):
        if not s.get(Node, ident):
            raise HTTPException(404, "unknown node")
        ensure_revision_snapshot(s, ident, cipher, keep=alert_settings.revision_history_keep)
        revisions = s.scalars(select(NodeRevisionHistory).where(
            NodeRevisionHistory.node_id == ident,
            NodeRevisionHistory.revision.in_((before, after)),
        )).all()
        by_revision = {item.revision: item for item in revisions}
        if len(by_revision) != 2:
            raise HTTPException(404, "unknown revision")
        return {"before": before, "after": after, "changes": state_diff(
            load_state(by_revision[before], cipher), load_state(by_revision[after], cipher)
        )}

    @app.get("/v1/nodes/{ident}/revisions/{revision}", dependencies=[Depends(auth)])
    def get_node_revision(ident: int, revision: int, s: Session = Depends(db)):
        if not s.get(Node, ident):
            raise HTTPException(404, "unknown node")
        ensure_revision_snapshot(s, ident, cipher, keep=alert_settings.revision_history_keep)
        item = s.scalar(select(NodeRevisionHistory).where(
            NodeRevisionHistory.node_id == ident,
            NodeRevisionHistory.revision == revision,
        ))
        if item is None:
            raise HTTPException(404, "unknown revision")
        return {
            "revision": item.revision, "checksum": item.checksum,
            "created_at": item.created_at, "actor": item.actor,
            "reason": item.reason, "summary": item.summary,
            "state": mask_state(load_state(item, cipher)),
        }

    @app.post("/v1/nodes/{ident}/revisions/{revision}/restore", dependencies=[Depends(auth)])
    def restore_node_revision(ident: int, revision: int, s: Session = Depends(db)):
        try:
            ensure_revision_snapshot(
                s, ident, cipher, keep=alert_settings.revision_history_keep
            )
            item = restore_revision(
                s, ident, revision, cipher, actor="api",
                keep=alert_settings.revision_history_keep,
            )
        except ValueError as exc:
            code = 404 if str(exc) in {"unknown node", "unknown revision"} else 422
            raise HTTPException(code, str(exc)) from None
        kick(s, [ident])
        return {"revision": item.revision, "pinned": True}

    @app.post("/v1/nodes/{ident}/unpin", dependencies=[Depends(auth)])
    def unpin_node(ident: int, s: Session = Depends(db)):
        n = s.get(Node, ident)
        if n is None:
            raise HTTPException(404, "unknown node")
        if n.pinned:
            n.pinned = False
            service._event(s, "node.unpinned", str(ident), {"actor": "api"})
            service.bump_revision(
                s, ident, cipher, actor="api", reason="unpin"
            )
            kick(s, [ident])
        return {"id": ident, "pinned": False}

    def identity_actor(request: Request, authorization: str | None = Header(default=None), x_csrf_token: str | None = Header(default=None)):
        info, bearer = admin_actor(request, authorization, x_csrf_token)
        if info:
            web_gate()
        return info.username if info else bearer

    @app.get("/v1/nodes/{ident}/identity", dependencies=[Depends(identity_actor)])
    def get_node_identity(ident: int, s: Session = Depends(db)):
        from . import node_identity
        from .models import NodeIdentity
        current = s.get(Node, ident)
        if current is None:
            raise HTTPException(404, "unknown node")
        return node_identity.identity_status(current, s.get(NodeIdentity, ident))

    @app.post("/v1/nodes/{ident}/identity/probe", dependencies=[Depends(identity_actor)])
    async def probe_node_identity(ident: int):
        from . import node_identity
        try:
            result = await node_identity.probe(sessions, ident)
        except node_identity.IdentityConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(404 if str(exc) == "unknown node" else 422, str(exc)) from exc
        close_ssh(ident)
        return result

    @app.post("/v1/nodes/{ident}/identity/confirm")
    def confirm_node_identity(ident: int, body: dict, s: Session = Depends(db), actor: str = Depends(identity_actor)):
        from . import node_identity
        from .models import NodeIdentity
        if type(body.get("revision")) is not int or not isinstance(body.get("fingerprint"), str):
            raise HTTPException(422, "revision and fingerprint are required")
        try:
            node_identity.confirm(s, ident, body["revision"], body["fingerprint"], actor)
        except node_identity.IdentityConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        close_ssh(ident)
        return node_identity.identity_status(s.get(Node, ident), s.get(NodeIdentity, ident))

    @app.patch("/v1/nodes/{ident}",dependencies=[Depends(auth)])
    def patch_node(ident:int,body:NodePatch,s:Session=Depends(db)):
        return apply_node_patch(ident,body.model_dump(exclude_unset=True),s)

    def apply_node_patch(ident,body,s):
        identity_fields = {"ssh_host", "ssh_port", "ssh_user", "ssh_key_id",
                           "ssh_private_key", "ssh_public_key", "ssh_password", "mgmt_mode"}
        if identity_fields & body.keys():
            if s.bind.dialect.name == "sqlite":
                s.connection().exec_driver_sql("BEGIN IMMEDIATE")
            n = s.scalar(select(Node).where(Node.id == ident).with_for_update())
        else:
            n = s.get(Node, ident)
        if not n: raise HTTPException(404,"unknown node")
        changed = any(key in body and (key in {"ssh_private_key", "ssh_password"}
                      or body[key] != getattr(n, key)) for key in identity_fields)
        if changed and s.scalar(select(ProvisionJob.id).where(ProvisionJob.node_id == ident,
                ProvisionJob.state.in_(("queued", "running"))).limit(1)):
            raise HTTPException(409, "node identity cannot change while provisioning is active")
        address_before = (n.ssh_host, n.ssh_port)
        proposed = {"kind": n.kind, "wan_interface": n.wan_interface, "hop_ip": n.hop_ip, **body}
        mode = body.get("mgmt_mode", n.mgmt_mode)
        if mode != "pull" and (not body.get("ssh_host", n.ssh_host) or not body.get("ssh_user", n.ssh_user)):
            raise HTTPException(422, "ssh_host and ssh_user are required unless mgmt_mode is pull")
        if mode == "pull" and n.mgmt_mode != "pull":
            if "ssh_host" not in body: n.ssh_host = "-"
            if "ssh_user" not in body: n.ssh_user = "pull"
        if proposed["kind"] == "awg" and (proposed["wan_interface"] is not None or proposed["hop_ip"] is not None):
            raise HTTPException(422, "awg nodes cannot set wan_interface or hop_ip")
        if body.get("snat_ip"): service.check_node_snat(s, ident, body["snat_ip"])
        if body.get("ssh_key_id") is not None and s.get(SshKey, body["ssh_key_id"]) is None:
            raise HTTPException(422, "unknown ssh_key_id")
        for k,v in body.items():
            if k == "agent_token":
                n.agent_token_enc = cipher.encrypt(v)
            elif k == "ssh_private_key":
                n.ssh_private_key_enc = cipher.encrypt(v) if v else None
            elif k == "ssh_password":
                n.ssh_password_enc = cipher.encrypt(v) if v else None
            elif k == "provision":
                options = valid_options(v) if v is not None else {}
                options.setdefault("method", (n.provision_options or {}).get("method", "docker"))
                n.provision_options = options
            else:
                setattr(n, k, v)
        if (n.ssh_host, n.ssh_port) != address_before:
            from . import node_identity
            s.flush()
            node_identity.invalidate_identity(s, ident)
        if set(body) & {"backend_ip", "ssh_host", "mgmt_mode", "hop_ip"}:
            validate_node_backends(s, n)
        hop_ids = []
        if body:
            service.bump_revision(s,ident,cipher)
            if n.kind == "hop" and {"hop_ip", "wan_interface"} & body.keys():
                service._bump_probe_runners(s,hop_id=ident,crypto=cipher)
            if n.kind == "awg":
                service._bump_probe_runners(s,runner_node_id=ident,crypto=cipher)
            if set(body) & {"backend_ip", "ssh_host", "mgmt_mode"}:
                hop_ids = s.scalars(select(HopLink.hop_id).join(Placement, Placement.instance_id == HopLink.instance_id)
                                    .where(Placement.node_id == ident)).all()
                for hop_id in hop_ids:
                    service.bump_revision(s,hop_id,cipher)
        if body.get("enabled") is False or n.mgmt_mode == "pull" or {"ssh_host","ssh_port","ssh_user"} & body.keys():
            close_ssh(ident)
        kick(s,[ident, *hop_ids]); return node(n,s)

    @app.get("/v1/hops/{hop_id}/links", dependencies=[Depends(auth)])
    def list_hop_links(hop_id: int, s: Session=Depends(db)):
        hop=s.get(Node,hop_id)
        if not hop or hop.kind != "hop": raise HTTPException(404,"unknown hop")
        result=[]
        for link in s.scalars(select(HopLink).where(HopLink.hop_id==hop_id)).all():
            result.append(hop_link_details(s, hop_id, link.instance_id))
        return result

    @app.put("/v1/hops/{hop_id}/links/{instance_id}",dependencies=[Depends(auth)],status_code=204)
    def put_hop_link(hop_id:int,instance_id:int,s:Session=Depends(db)):
        hop,instance=s.get(Node,hop_id),s.get(Instance,instance_id)
        if not hop or hop.kind!="hop": raise HTTPException(404,"unknown hop")
        if not instance: raise HTTPException(404,"unknown instance")
        if not s.scalar(select(HopLink).where(HopLink.hop_id==hop_id,HopLink.instance_id==instance_id)):
            service.create_hop_link(s,hop_id,instance_id,cipher)
        kick(s,[hop_id]); return Response(status_code=204)

    @app.delete("/v1/hops/{hop_id}/links/{instance_id}",dependencies=[Depends(auth)],status_code=204)
    def delete_hop_link(hop_id:int,instance_id:int,s:Session=Depends(db)):
        hop=s.get(Node,hop_id)
        if not hop or hop.kind!="hop": raise HTTPException(404,"unknown hop")
        if not s.get(Instance,instance_id): raise HTTPException(404,"unknown instance")
        if not service.delete_hop_link(s,hop_id,instance_id,cipher): raise HTTPException(404,"unknown hop link")
        kick(s,[hop_id]); return Response(status_code=204)

    def switch_op(s,ident,node_id):
        if not s.get(Instance,ident): raise HTTPException(404,"unknown instance")
        old=s.scalar(select(Placement).where(Placement.instance_id==ident,Placement.role=="active").order_by(Placement.weight.desc(),Placement.node_id))
        target=s.scalar(select(Placement).where(Placement.instance_id==ident,Placement.node_id==node_id))
        if not target: raise HTTPException(409,"node has no placement for instance")
        old_id=old.node_id if old else None
        service.switch_active(s,ident,node_id,cipher)
        placements=s.scalars(select(Placement).where(Placement.instance_id==ident)).all()
        hops=s.scalars(select(HopLink.hop_id).where(HopLink.instance_id==ident)).all()
        kick(s,[p.node_id for p in placements]+hops)
        return dict(instance_id=ident,from_node_id=old_id,to_node_id=node_id,changed=old_id!=node_id)

    def remove_placement_op(s,ident,node_id):
        if not s.get(Instance,ident): raise HTTPException(404,"unknown instance")
        p=s.scalar(select(Placement).where(Placement.instance_id==ident,Placement.node_id==node_id))
        if not p: raise HTTPException(404,"unknown placement")
        s.delete(p); s.flush()
        service.bump_revision(s,node_id,cipher)
        service._bump_hops(s,ident,cipher)
        hops=s.scalars(select(HopLink.hop_id).where(HopLink.instance_id==ident)).all()
        kick(s,[node_id,*hops])
        return dict(instance_id=ident,node_id=node_id)

    @app.post("/v1/instances/{ident}/switch",dependencies=[Depends(auth)])
    def switch_instance(ident:int,body:SwitchIn,s:Session=Depends(db)):
        return switch_op(s,ident,body.node_id)

    @app.delete("/v1/nodes/{ident}",dependencies=[Depends(auth)],status_code=204)
    def delete_node(ident:int,s:Session=Depends(db)):
        n=s.get(Node,ident)
        if not n: raise HTTPException(404,"unknown node")
        if s.scalar(select(Placement.id).where(Placement.node_id==ident)): raise HTTPException(409,"node has placements")
        s.delete(n); close_ssh(ident); return Response(status_code=204)

    def add_peer_op(s,ident,name,owner):
        if owner == service.PROBE_OWNER:
            raise HTTPException(422, "owner is reserved")
        try:
            if owner:
                user = s.scalar(select(User).where(User.username == users.normalize_username(owner)))
                if user:
                    user_call(users.check_instance_access, s, user, ident)
            p=service.add_peer(s,ident,name,owner=owner,crypto=cipher)
        except users.UserError as exc:
            raise HTTPException(
                409 if exc.code == "conflict" else 403, detail={"error": exc.code, "detail": str(exc)}
            ) from None
        except ValueError as exc:
            if "no free peer IPs" in str(exc):
                raise HTTPException(409, "instance subnet has no free peer address") from exc
            raise
        kick(s,placed_nodes(s,ident)); return peer(p)

    @app.post("/v1/instances/{ident}/peers",dependencies=[Depends(auth)],status_code=201)
    def create_peer(ident:int,body:PeerIn,s:Session=Depends(db)):
        return add_peer_op(s,ident,body.name,body.owner)

    @app.get("/v1/instances/{ident}/peers",dependencies=[Depends(auth)])
    def list_peers(ident:int,owner:str|None=None,enabled:bool|None=None,limit:int=Query(100,ge=1,le=1000),offset:int=Query(0,ge=0),s:Session=Depends(db)):
        q=select(Peer).where(Peer.instance_id==ident, ordinary_peer())
        if owner is not None:
            user = s.scalar(select(User).where(User.username == users.normalize_username(owner)))
            q = q.where(Peer.user_id == user.id) if user else q.where(False)
        if enabled is not None:q=q.where(Peer.enabled==enabled)
        records = list(s.scalars(q.offset(offset).limit(limit)).all())
        refresh_stats_for_peers(s, records)
        return [{**peer(p), **stored_peer_stats(s, p.id)} for p in records]

    @app.get("/v1/peers/{ident}",dependencies=[Depends(auth)])
    def get_peer(ident:int,s:Session=Depends(db)):
        p=s.get(Peer,ident)
        if not p or p.owner == service.PROBE_OWNER: raise HTTPException(404,"unknown peer")
        refresh_stats_for_peers(s, [p])
        return {**peer(p), **stored_peer_stats(s, p.id)}

    @app.patch("/v1/peers/{ident}",dependencies=[Depends(auth)])
    def patch_peer(ident:int,body:PeerPatch,s:Session=Depends(db)):
        p=s.get(Peer,ident)
        if not p or p.owner == service.PROBE_OWNER: raise HTTPException(404,"unknown peer")
        body=body.model_dump(exclude_unset=True)
        nodes=placed_nodes(s,p.instance_id)
        if "enabled" in body: service.set_peer_enabled(s,ident,body.pop("enabled"),cipher)
        for k,v in body.items():setattr(p,k,v)
        if body:
            s.flush()
            for n in nodes:service.bump_revision(s,n,cipher)
        kick(s,nodes); return peer(p)

    def peer_remove_op(s,ident):
        p=s.get(Peer, ident)
        if not p or p.owner == service.PROBE_OWNER: raise HTTPException(404,"unknown peer")
        nodes=placed_nodes(s,p.instance_id)
        if not service.remove_peer(s,ident,cipher): raise HTTPException(404,"unknown peer")
        kick(s,nodes)

    def peer_bulk_remove_op(s,instance_id,peer_ids,username=None):
        ids=list(dict.fromkeys(peer_ids))
        if not ids: raise HTTPException(422,"no peers selected")
        peers=list(s.scalars(select(Peer).where(Peer.id.in_(ids))).all())
        by_id={p.id:p for p in peers}
        if len(by_id) != len(ids): raise HTTPException(404,"unknown peer")
        user=users.get_user(s,username) if username is not None else None
        if username is not None and user is None: raise HTTPException(404,"unknown peer")
        for ident in ids:
            p=by_id[ident]
            if p.instance_id != instance_id or p.owner == service.PROBE_OWNER: raise HTTPException(404,"unknown peer")
            if user is not None and p.user_id != user.id: raise HTTPException(404,"unknown peer")
        nodes=placed_nodes(s,instance_id)
        for ident in ids:
            if not service.remove_peer(s,ident,cipher): raise HTTPException(404,"unknown peer")
        return ids,nodes

    @app.delete("/v1/peers/{ident}",dependencies=[Depends(auth)],status_code=204)
    def delete_peer(ident:int,s:Session=Depends(db)):
        peer_remove_op(s,ident); return Response(status_code=204)

    def peer_enabled_op(s,ident,enabled):
        p=s.get(Peer,ident)
        if not p or p.owner == service.PROBE_OWNER: raise HTTPException(404,"unknown peer")
        nodes=placed_nodes(s,p.instance_id)
        service.set_peer_enabled(s,ident,enabled,cipher)
        kick(s,nodes); return peer(p)

    def peer_config_op(s,ident,endpoint_host=None,actor=None):
        p=s.get(Peer, ident)
        if not p or p.owner == service.PROBE_OWNER: raise HTTPException(404,"unknown peer")
        if not p.private_key_enc: raise HTTPException(422,"peer has no client private key; client config cannot be rendered")
        instance=s.get(Instance,p.instance_id)
        endpoint_host=instance.endpoint_host or endpoint_host
        if not endpoint_host: raise HTTPException(422,"endpoint_host is required")
        text=service.render_client_config(s,ident,endpoint_host,crypto=cipher)
        s.add(Event(kind="peer.config_issued",subject=str(ident),data={"by":actor} if actor else {}))
        return text

    @app.get("/v1/peers/{ident}/config",dependencies=[Depends(auth)])
    def peer_config(ident:int,endpoint_host:str|None=None,s:Session=Depends(db)):
        return Response(peer_config_op(s,ident,endpoint_host),media_type="text/plain",headers={"Cache-Control":"no-store"})

    def peer_reissue_op(s,ident):
        p=s.get(Peer,ident)
        if not p or p.owner == service.PROBE_OWNER: raise HTTPException(404,"unknown peer")
        nodes=placed_nodes(s,p.instance_id)
        service.reissue_peer_key(s,ident,cipher)
        kick(s,nodes); return peer(p)

    @app.post("/v1/peers/{ident}/reissue",dependencies=[Depends(auth)],status_code=201)
    def reissue_peer(ident:int,s:Session=Depends(db)):
        return peer_reissue_op(s,ident)

    def probe_dict(p):
        result = app.state.reconciler.probe_statuses().get(p.id) if app.state.reconciler and callable(getattr(app.state.reconciler, "probe_statuses", None)) else None
        return dict(id=p.id, hop_id=p.hop_id, instance_id=p.instance_id,
                    runner_node_id=p.runner_node_id, interface=probe_iface_name(p.id), created_at=p.created_at,
                    status=result.state.value if result else "UNKNOWN",
                    handshake_age_seconds=int(result.age_seconds) if result and result.age_seconds is not None else None)

    @app.post("/v1/probes", dependencies=[Depends(auth)], status_code=201)
    def create_probe(body: ProbeIn, s: Session = Depends(db)):
        try:
            p = service.create_probe(s, body.hop_id, body.instance_id, body.runner_node_id, crypto=cipher)
        except ValueError as exc:
            if "already exists" in str(exc):
                raise HTTPException(409, str(exc)) from exc
            raise
        kick(s, [p.runner_node_id, *placed_nodes(s, p.instance_id)])
        return probe_dict(p)

    @app.get("/v1/probes", dependencies=[Depends(auth)])
    def get_probes(hop_id: int | None = None, instance_id: int | None = None,
                   runner_node_id: int | None = None, s: Session = Depends(db)):
        query = select(Probe).order_by(Probe.id)
        for field, value in ((Probe.hop_id, hop_id), (Probe.instance_id, instance_id),
                             (Probe.runner_node_id, runner_node_id)):
            if value is not None:
                query = query.where(field == value)
        return [probe_dict(p) for p in s.scalars(query).all()]

    @app.get("/v1/probes/{ident}", dependencies=[Depends(auth)])
    def get_probe(ident: int, s: Session = Depends(db)):
        p = s.get(Probe, ident)
        if not p: raise HTTPException(404, "unknown probe")
        return probe_dict(p)

    @app.delete("/v1/probes/{ident}", dependencies=[Depends(auth)], status_code=204)
    def remove_probe(ident: int, s: Session = Depends(db)):
        p = s.get(Probe, ident)
        if not p: raise HTTPException(404, "unknown probe")
        runner = p.runner_node_id
        instance_id = p.instance_id
        service.delete_probe(s, ident, cipher)
        if app.state.reconciler and callable(getattr(app.state.reconciler, "forget_probe", None)):
            app.state.reconciler.forget_probe(ident)
        kick(s, [runner, *placed_nodes(s, instance_id)])
        return Response(status_code=204)

    @app.post("/v1/nodes/{ident}/reconcile",dependencies=[Depends(auth)],status_code=202)
    def reconcile(ident:int, s: Session=Depends(db)):
        if not s.get(Node, ident): raise HTTPException(404,"unknown node")
        r=app.state.reconciler
        if not r: raise HTTPException(503,"reconciler disabled")
        r.kick(ident,force=True); return {"status":"accepted"}

    @app.post("/v1/nodes/{ident}/revision-quarantine/release")
    async def release_revision_quarantine(ident: int, body: dict, actor=Depends(token_admin)):
        from .agent_client import AgentClient
        from .node_writer import node_writer

        if set(body) != {'confirm'} or body['confirm'] is not True:
            raise HTTPException(422, 'confirm must be true')
        if getattr(app.state, 'observation_only', False):
            raise HTTPException(409, 'quarantine release disabled in observation-only mode')
        r = app.state.reconciler
        if not r:
            raise HTTPException(503, 'reconciler disabled')
        async with node_writer(sessions, ident):
            with sessions() as s:
                node = s.get(Node, ident)
                if node is None:
                    raise HTTPException(404, 'unknown node')
                observed = s.get(NodeObserved, ident)
                if observed is None or observed.quarantine_node_revision is None:
                    raise HTTPException(409, 'node is not revision quarantined')
                try:
                    async with asyncio.timeout(alert_settings.reconcile_node_timeout):
                        async with r.transport_factory(node).open(node) as conn:
                            revision, checksum, state, verified = await AgentClient(conn).get_state_with_evidence()
                except Exception:
                    raise HTTPException(503, 'cannot verify current agent state') from None
                pointer = s.get(NodeRevision, ident, populate_existing=True)
                if pointer is None or type(revision) is not int or not 0 <= revision <= pointer.desired_revision:
                    raise HTTPException(409, 'invalid agent revision or node revision is still ahead')
                desired_revision = pointer.desired_revision
                s.add(Event(kind='node.revision_quarantine_released', subject=str(ident), data={
                    'actor': actor, 'quarantined_node_revision': observed.quarantine_node_revision,
                    'node_revision': revision, 'desired_revision': pointer.desired_revision,
                }))
                observed.quarantine_node_revision = None
                observed.state = None
                observed.bind_ack_revision = None
                s.commit()
            r.kick(ident, force=True)
        return {'quarantined': False, 'node_revision': revision, 'desired_revision': desired_revision}

    @app.post("/v1/nodes/{ident}/plan-diagnostic")
    async def plan_diagnostic(ident: int, response: Response, actor=Depends(token_admin), s: Session = Depends(db)):
        from .push import PreviewContextChanged, preview_node_plan
        node = s.get(Node, ident)
        if not node:
            raise HTTPException(404, "unknown node")
        reconciler = app.state.reconciler
        if not reconciler:
            raise HTTPException(503, "reconciler disabled")
        try:
            plan, identity, context = await preview_node_plan(s, ident, actor=actor, transport=reconciler.transport_factory(node), crypto=cipher)
        except PreviewContextChanged:
            raise HTTPException(409, detail={"code": "preview_stale"}) from None
        except Exception:
            raise HTTPException(503, detail={"code": "preview_unavailable"}) from None
        response.headers["Cache-Control"] = "no-store"
        return {"status": "preview_unavailable", "approval_available": False,
                "node_id": ident, "actor": actor, "connection": identity, "diagnostic": plan}

    from .reviewed_routes import register_reviewed_routes
    register_reviewed_routes(app, token_admin, db, cipher)

    @app.post("/v1/nodes/{ident}/device-preview")
    async def device_preview(ident: int, response: Response, actor=Depends(token_admin), s: Session = Depends(db)):
        from .push import preview_node_devices
        node = s.get(Node, ident)
        if not node:
            raise HTTPException(404, "unknown node")
        reconciler = app.state.reconciler
        if not reconciler:
            raise HTTPException(503, "reconciler disabled")
        try:
            result = await preview_node_devices(s, ident, transport=reconciler.transport_factory(node), crypto=cipher)
        except Exception:
            raise HTTPException(503, detail={"code": "device_preview_unavailable"}) from None
        response.headers["Cache-Control"] = "no-store"
        return result

    @app.post("/v1/nodes/{ident}/apply-dangerous",dependencies=[Depends(auth)])
    async def apply_dangerous(ident:int,body:dict,s:Session=Depends(db)):
        if body!={"confirm":True}: raise HTTPException(422,"confirm must be true")
        if not s.get(Node, ident): raise HTTPException(404,"unknown node")
        r=app.state.reconciler
        if not r: raise HTTPException(503,"reconciler disabled")
        outcome=await r.apply_dangerous(ident)
        raise HTTPException(409, {"code": "preview_unavailable", "message": outcome.error})

    @app.post("/v1/nodes/rotate-ssh-keys",dependencies=[Depends(auth)])
    async def rotate_ssh_keys():
        if app.state.observation_only:
            raise HTTPException(409, "SSH key rotation disabled in observation-only mode")
        results=await key_rotation.rotate_all_nodes(alert_settings,cipher,sessions,actor="api",
                                                    operation_queue=app.state.operation_queue)
        rotated=sum(r["status"]=="rotated" for r in results)
        return {"results":results,"rotated":rotated,"failed":len(results)-rotated}

    @app.post("/v1/nodes/{ident}/rotate-ssh-key",dependencies=[Depends(auth)])
    async def rotate_ssh_key(ident:int):
        if app.state.observation_only:
            raise HTTPException(409, "SSH key rotation disabled in observation-only mode")
        try:
            return await key_rotation.rotate_node_ssh_key_queued(ident,alert_settings,cipher,sessions,
                                                                  app.state.operation_queue,actor="api")
        except key_rotation.KeyRotationError as exc:
            raise HTTPException({"no_per_node_key":409,"not_found":404}.get(exc.code,502),exc.code) from None

    @app.get("/v1/events",dependencies=[Depends(auth)])
    def events(limit:int=Query(100,ge=1,le=1000),kind:str|None=None,subject:str|None=None,s:Session=Depends(db)):
        q=select(Event).order_by(Event.id.desc())
        if kind:q=q.where(Event.kind==kind)
        if subject:q=q.where(Event.subject==subject)
        return [dict(id=e.id,ts=e.ts,kind=e.kind,subject=e.subject,data=e.data) for e in s.scalars(q.limit(limit)).all()]

    @app.get("/v1/status",dependencies=[Depends(auth)])
    def status(s:Session=Depends(db)):
        return status_summary(s)

    def status_summary(s):
        state_by_node = dict(s.execute(
            select(Node.id, NodeObserved.state).outerjoin(NodeObserved, NodeObserved.node_id == Node.id)
        ).all())
        reconciler = app.state.reconciler
        if reconciler and hasattr(reconciler, "status"):
            state_by_node.update({
                node_id: status.state.value
                for node_id, status in reconciler.status().items()
            })
        states = {key: 0 for key in [
            "IN_SYNC", "SYNCING", "UNREACHABLE", "BLOCKED_PINNED", "BLOCKED_DANGEROUS",
            "BLOCKED_REVISION_AHEAD", "BLOCKED_INVALID", "BLOCKED_AUTH", "DISABLED", "UNKNOWN", "OBSERVED",
        ]}
        for state in state_by_node.values():
            states[state if state in states else "UNKNOWN"] += 1
        return {"nodes_by_state":states,"nodes_unhealthy":s.scalar(select(func.count(NodeObserved.node_id)).where(NodeObserved.healthy.is_(False))),
                "nodes_online":s.scalar(select(func.count(NodeObserved.node_id)).where(NodeObserved.healthy.is_(True))),
                "instances":s.scalar(select(func.count(Instance.id))),"peers":s.scalar(select(func.count(Peer.id)).where(ordinary_peer()))}

    # Registered unconditionally: the web gate (web_enabled) is checked per request, so it can change live.
    def node_view(s, ident):
        n = s.get(Node, ident)
        return node(n, s) if n else None

    def node_revisions(s, ident):
        ensure_revision_snapshot(
            s, ident, cipher, keep=alert_settings.revision_history_keep
        )
        return [{
            "revision": item.revision,
            "created_at": item.created_at,
            "actor": item.actor,
            "reason": item.reason,
            "summary": item.summary,
        } for item in s.scalars(
            select(NodeRevisionHistory)
            .where(NodeRevisionHistory.node_id == ident)
            .order_by(NodeRevisionHistory.revision.desc())
        ).all()]

    def node_revision_diff(s, ident, before, after):
        entries = s.scalars(select(NodeRevisionHistory).where(
            NodeRevisionHistory.node_id == ident,
            NodeRevisionHistory.revision.in_((before, after)),
        )).all()
        by_revision = {entry.revision: entry for entry in entries}
        if len(by_revision) != 2:
            return None
        return state_diff(
            load_state(by_revision[before], cipher),
            load_state(by_revision[after], cipher),
        )

    def restore_web_revision(s, ident, revision, actor):
        item = restore_revision(
            s, ident, revision, cipher, actor=actor,
            keep=alert_settings.revision_history_keep,
        )
        kick(s, [ident])
        return item

    def unpin_web_node(s, ident, actor):
        item = s.get(Node, ident)
        if item is None:
            raise ValueError("unknown node")
        if item.pinned:
            item.pinned = False
            service._event(s, "node.unpinned", str(ident), {"actor": actor})
            service.bump_revision(s, ident, cipher, actor=actor, reason="unpin")
            kick(s, [ident])

    def instance_view(s, ident):
        i = s.get(Instance, ident)
        return inst(i, s) if i else None

    def peers_page(s, ident, limit, offset, username=None, q=None, status=None, online=None, sort="name", direction="asc"):
        scope = select(Peer).where(
            Peer.instance_id == ident,
            ordinary_peer(),
        )
        if username is not None:
            owner_user = users.get_user(s, username)
            scope = scope.where(Peer.user_id == owner_user.id)
        # Stats predicates and ordering must use the same snapshot that is rendered.
        # Refresh the whole scoped list first; otherwise a page selected on old rows
        # could show a freshly scraped status that no longer matches the filter.
        stats_driven = bool(online) or sort in {"online", "handshake", "rx", "tx"}
        if stats_driven:
            refresh_stats_for_peers(s, list(s.scalars(scope)))
        query = scope.outerjoin(PeerStats, PeerStats.peer_id == Peer.id)
        if q:
            like = f"%{q}%"
            query = query.where(or_(Peer.name.ilike(like), Peer.owner.ilike(like), Peer.allowed_ip.ilike(like)))
        if status == "enabled":
            query = query.where(Peer.enabled.is_(True))
        elif status == "disabled":
            query = query.where(Peer.enabled.is_(False))
        if online == "online":
            query = query.where(PeerStats.online.is_(True), PeerStats.stale.is_not(True))
        elif online == "stale":
            query = query.where(PeerStats.stale.is_(True))
        elif online == "offline":
            query = query.where(or_(PeerStats.peer_id.is_(None), PeerStats.online.is_not(True)),
                                or_(PeerStats.stale.is_(None), PeerStats.stale.is_(False)))
        total = s.scalar(select(func.count()).select_from(query.subquery()))
        columns = {
            "name": (Peer.name,), "owner": (Peer.owner,), "address": (Peer.allowed_ip,),
            "status": (Peer.enabled,), "handshake": (PeerStats.latest_handshake,),
            "online": (case((PeerStats.stale.is_(True), 2), (PeerStats.online.is_(True), 0), else_=1),),
            "rx": (PeerStats.rx_total,), "tx": (PeerStats.tx_total,), "created": (Peer.created_at,),
        }
        descending = direction == "desc"
        order = [(column.desc() if descending else column.asc()) for column in columns.get(sort, columns["name"])]
        order.append(Peer.id.desc() if descending else Peer.id.asc())
        records = list(s.scalars(query.order_by(*order).offset(offset).limit(limit)))
        if not stats_driven:
            refresh_stats_for_peers(s, records)
        return [
            {**peer(p), **stored_peer_stats(s, p.id)}
            for p in records
        ], total

    def requests_page(s, status, limit, offset, q=None, sort="id", direction="desc", request_id=None):
        query = select(UserRequest)
        if request_id is not None:
            query = query.where(UserRequest.id == request_id)
        else:
            if status:
                query = query.where(UserRequest.status == status)
            if q:
                like = f"%{q}%"
                query = query.where(or_(
                    cast(UserRequest.id, String).ilike(like),
                    UserRequest.username.ilike(like),
                    UserRequest.first_name.ilike(like),
                    UserRequest.last_name.ilike(like),
                    UserRequest.type.ilike(like),
                    UserRequest.status.ilike(like),
                    cast(UserRequest.tg_id, String).ilike(like),
                ))
        total = s.scalar(select(func.count()).select_from(query.subquery()))
        columns = {
            "id": (UserRequest.id,), "type": (UserRequest.type,), "requester": (UserRequest.username,),
            "status": (UserRequest.status,), "requested": (UserRequest.requested_at,),
            "decided": (UserRequest.decided_at,),
        }
        descending = direction == "desc"
        order = [(column.desc() if descending else column.asc()) for column in columns.get(sort, columns["id"])]
        if sort != "id":
            order.append(UserRequest.id.desc() if descending else UserRequest.id.asc())
        return [request_json(r) for r in s.scalars(query.order_by(*order).limit(limit).offset(offset))], total

    def approve_op(s, ident, default_limit, instance_ids=None):
        return user_call(users.approve_request, s, ident, None, None, default_limit, instance_ids)

    def decline_op(s, ident):
        return user_call(users.decline_request, s, ident, None, None)

    def ui_delete_instance(s, ident):
        item = s.get(Instance, ident)
        if not item:
            raise HTTPException(404, "unknown instance")
        if s.scalar(select(Peer.id).where(Peer.instance_id == ident)) or s.scalar(
            select(Placement.id).where(Placement.instance_id == ident)
        ):
            raise HTTPException(409, "instance has peers or placements")
        s.delete(item)

    def ui_delete_node(s, ident):
        item = s.get(Node, ident)
        if not item:
            raise HTTPException(404, "unknown node")
        if s.scalar(select(Placement.id).where(Placement.node_id == ident)):
            raise HTTPException(409, "node has placements")
        s.delete(item)

    webui.mount(app, sessions=sessions, enabled=lambda: alert_settings.web_enabled, lookup=app_web_sessions.lookup, status=status_summary,
                nodes=lambda s: [node(n, s) for n in s.scalars(select(Node).order_by(Node.name))],
                node_view=node_view, provision=lambda: app.state.provision,
                instances=lambda s: [inst(i, s) for i in s.scalars(select(Instance).order_by(Instance.name))],
                instance_view=instance_view, peers_page=peers_page,
                ops=SimpleNamespace(add_peer=add_peer_op, set_enabled=peer_enabled_op, remove_peer=peer_remove_op,
                                    remove_peers=peer_bulk_remove_op,
                                    config=peer_config_op, switch=switch_op, failover=failover_op, approve=approve_op,
                                     decline=decline_op, bootstrap=bootstrap_file_op, reissue=peer_reissue_op,
                                     delete_instance=ui_delete_instance, delete_node=ui_delete_node, remove_placement=remove_placement_op),
                failovers=failovers_page, failover_info=failover_info, requests=requests_page,
                bootstrap_info=lambda: dict(bootstrap_status(), configured_apply=alert_settings.bootstrap_apply),
                save_failover_settings=save_failover_settings, password_locked=admin_password_locked,
                crypto=cipher, kick=lambda ids: kick(None, ids),
                revoke_account=app_web_sessions.revoke_account,
                refresh_peer_stats=lambda s, records: refresh_stats_for_peers(s, records),
                peer_stats=lambda s, ident: stored_peer_stats(s, ident),
                node_revisions=node_revisions,
                node_revision_diff=node_revision_diff,
                restore_node_revision=restore_web_revision,
                edit_node=lambda s, ident, changes: apply_node_patch(ident, NodePatch(**changes).model_dump(exclude_unset=True), s),
                unpin_node=unpin_web_node, env_token=lambda: token, allow_no_auth=allow_no_auth,
                live=alert_settings, readiness=readiness_probe)

    app.state.setup = setup_state
    setup_mode.install(app, state=setup_state, sessions=sessions, sessions_store=app_web_sessions, live=alert_settings,
                       api_open=lambda: allow_no_auth or api_tokens.has_tokens(token, sessions))

    def user_json(u, s):
        return dict(username=u.username, tg_id=u.tg_id, tg_username=u.tg_username, role=u.role, config_limit=u.config_limit,
                    status=u.status, created_at=u.created_at, disabled_at=u.disabled_at,
                    disabled_by=u.disabled_by, language=u.language, web_enabled=u.web_enabled,
                    source=u.source,
                    device_count=users.count_user_devices(s, u.username))

    def user_call(fn, *args, **kwargs):
        try: return fn(*args, **kwargs)
        except users.UserError as exc:
            status = {"not_found":404,"conflict":409,"forbidden":403,"not_allowed":409,"invalid":422,
                      "instance_access_required":403,"device_limit_reached":403,"instance_not_found":404}[exc.code]
            raise HTTPException(status, detail={"error":exc.code,"detail":str(exc)}) from None

    @app.post("/v1/users/resolve", dependencies=[Depends(auth)])
    def resolve_user(body: ResolveUserIn, s: Session = Depends(db)):
        u = user_call(users.resolve_user, s, body.tg_id, body.username, language=body.language)
        if not u: raise HTTPException(404, detail={"error":"not_found","detail":"user not found"})
        return user_json(u, s)

    @app.put("/v1/users/{username}", dependencies=[Depends(auth)])
    def put_user(username: str, body: UserEnsureIn, s: Session = Depends(db)):
        existed = user_call(users.get_user, s, username)
        u = user_call(users.ensure_admin, s, username) if body.role == "admin" else user_call(users.ensure_user, s, username, config_limit=body.config_limit)
        return JSONResponse(status_code=200 if existed else 201, content=jsonable_encoder(user_json(u, s)))

    @app.get("/v1/users", dependencies=[Depends(auth)])
    def list_users(status: str | None = None, role: str | None = None, s: Session = Depends(db)):
        return [user_json(u, s) for u in users.list_users(s, status, role)]

    @app.get("/v1/users/{username}", dependencies=[Depends(auth)])
    def get_user(username: str, s: Session = Depends(db)):
        u = user_call(users.get_user, s, username)
        if not u: raise HTTPException(404, detail={"error": "not_found", "detail": "user not found"})
        return user_json(u, s)

    @app.get("/v1/users/{username}/instances", dependencies=[Depends(auth)])
    def user_instances(username: str, s: Session = Depends(db)):
        u = user_call(users.get_user, s, username)
        result = []
        for instance, access in users.accessible_instances(s, username):
            item = inst(instance, s)
            item["device_limit"] = access.device_limit if access else None
            item["effective_device_limit"] = (
                access.device_limit if access and access.device_limit is not None
                else u.config_limit if access else -1
            )
            item["devices_used"] = s.scalar(select(func.count()).select_from(Peer).where(Peer.user_id == u.id, Peer.instance_id == instance.id)) or 0
            result.append(item)
        return result

    @app.get("/v1/users/{username}/instance-access", dependencies=[Depends(auth)])
    def user_instance_access(username: str, s: Session = Depends(db)):
        u = user_call(users.get_user, s, username)
        return [
            {"instance_id": access.instance_id, "instance": instance.name,
             "device_limit": access.device_limit,
             "effective_device_limit": access.device_limit if access.device_limit is not None else u.config_limit}
            for access, instance in users.list_instance_access(s, username)
        ]

    @app.put("/v1/users/{username}/instances/{instance_id}/access", dependencies=[Depends(auth)])
    def grant_user_instance_access(username: str, instance_id: int, body: InstanceAccessIn,
                                   s: Session = Depends(db)):
        access = user_call(users.grant_instance_access, s, username, instance_id, body.device_limit)
        return {"user_id": access.user_id, "instance_id": access.instance_id,
                "device_limit": access.device_limit}

    @app.delete("/v1/users/{username}/instances/{instance_id}/access", dependencies=[Depends(auth)],
                status_code=204)
    def revoke_user_instance_access(username: str, instance_id: int, s: Session = Depends(db)):
        user_call(users.revoke_instance_access, s, username, instance_id)
        return Response(status_code=204)

    @app.patch("/v1/users/{username}", dependencies=[Depends(auth)])
    def patch_user(username: str, body: UserPatchIn, s: Session = Depends(db)):
        u = user_call(users.get_user, s, username)
        if body.config_limit is not None: u = user_call(users.set_limit, s, username, body.config_limit)
        if body.role is not None: u = user_call(users.set_role, s, username, body.role)
        if "tg_username" in body.model_fields_set:
            tg_username = user_call(users.normalize_username, body.tg_username) if body.tg_username else None
            conflict = s.scalar(select(User.id).where(
                User.id != u.id,
                or_(User.username == tg_username, User.tg_username == tg_username),
            )) if tg_username else None
            if conflict:
                raise HTTPException(409, detail={"error": "conflict"})
            u.tg_username = tg_username
        return user_json(u, s)

    @app.post("/v1/users/{username}/disable", dependencies=[Depends(auth)])
    def disable_user(username: str, body: DisableIn, s: Session = Depends(db)):
        u = user_call(users.get_user, s, username)
        ids = s.scalars(select(Peer.instance_id).where(Peer.user_id == u.id)).all()
        u = user_call(users.disable_user, s, username, body.by, crypto=cipher)
        for iid in ids: kick(s, placed_nodes(s, iid))
        return user_json(u, s)

    @app.post("/v1/users/{username}/enable", dependencies=[Depends(auth)])
    def enable_user(username: str, s: Session = Depends(db)):
        u = user_call(users.get_user, s, username)
        ids = s.scalars(select(Peer.instance_id).where(Peer.user_id == u.id)).all()
        u = user_call(users.enable_user, s, username, crypto=cipher)
        for iid in ids: kick(s, placed_nodes(s, iid))
        return user_json(u, s)

    @app.delete("/v1/users/{username}", dependencies=[Depends(auth)], status_code=204)
    def delete_user(username: str, s: Session = Depends(db)):
        u = user_call(users.get_user, s, username)
        ids = s.scalars(select(Peer.instance_id).where(Peer.user_id == u.id)).all()
        user_call(users.delete_user, s, username, crypto=cipher)
        for iid in ids: kick(s, placed_nodes(s, iid))
        return Response(status_code=204)

    def refresh_stats_for_peers(s, peers):
        node_ids = set()
        for item in peers:
            if not peer_snapshot_is_stale(s, item.id):
                continue
            placement = active_placement(s, item.instance_id)
            if placement:
                node_ids.add(placement.node_id)
        reconciler = app.state.reconciler
        refresh = getattr(reconciler, "refresh_stats_sync", None)
        if node_ids and callable(refresh):
            refresh(node_ids, timeout=2.5)
            # The scrape commits PeerStats from another session; drop only our
            # cached copies of those rows so the next read sees the new values.
            for item in peers:
                row = s.get(PeerStats, item.id)
                if row is not None:
                    s.expire(row)

    def device_json(p, s, *, refresh=True):
        instance = s.get(Instance, p.instance_id)
        if refresh:
            refresh_stats_for_peers(s, [p])
        stats = stored_peer_stats(s, p.id)
        return {**peer(p), "instance": instance.name, **stats}

    def get_device(s, ident):
        p = s.get(Peer, ident)
        if not p or p.owner == service.PROBE_OWNER:
            raise HTTPException(404, detail={"error": "not_found", "detail": "device not found"})
        return p

    @app.get("/v1/users/{username}/devices", dependencies=[Depends(auth)])
    def user_devices(username: str, s: Session = Depends(db)):
        u = user_call(users.get_user, s, username)
        query = select(Peer).where(Peer.user_id == u.id)
        if u.role != "admin":
            query = query.join(UserInstanceAccess, UserInstanceAccess.instance_id == Peer.instance_id).where(
                UserInstanceAccess.user_id == u.id
            )
        peers = s.scalars(query.order_by(Peer.id)).all()
        refresh_stats_for_peers(s, peers)
        return [device_json(p, s, refresh=False) for p in peers]

    @app.get("/v1/devices", dependencies=[Depends(auth)])
    def list_devices(owner: str | None = None, enabled: bool | None = None, active: bool | None = None,
                     limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
                     s: Session = Depends(db)):
        query = select(Peer).where(ordinary_peer()).order_by(Peer.id)
        if owner is not None:
            user = users.get_user(s, owner)
            query = query.where(Peer.user_id == user.id) if user else query.where(False)
        if enabled is not None:
            query = query.where(Peer.enabled.is_(enabled))
        peers = list(s.scalars(query).all())
        refresh_stats_for_peers(s, peers)
        items = [device_json(p, s, refresh=False) for p in peers]
        if active is not None:
            items = [item for item in items if item["active"] is active]
        return {"total": len(items), "items": items[offset:offset + limit]}

    @app.post("/v1/users/{username}/devices", dependencies=[Depends(auth)], status_code=201)
    def create_user_device(username: str, body: DeviceIn, s: Session = Depends(db)):
        if not s.get(Instance, body.instance_id):
            raise HTTPException(404, detail={"error": "not_found", "detail": "instance not found"})
        p = user_call(users.create_device, s, username, body.name, body.instance_id, crypto=cipher, admin_bypass=body.admin_bypass)
        kick(s, placed_nodes(s, body.instance_id))
        return device_json(p, s)

    @app.get("/v1/devices/{ident}", dependencies=[Depends(auth)])
    def read_device(ident: int, s: Session = Depends(db)):
        return device_json(get_device(s, ident), s)

    @app.patch("/v1/devices/{ident}", dependencies=[Depends(auth)])
    def patch_device(ident: int, body: DevicePatchIn, s: Session = Depends(db)):
        p = get_device(s, ident)
        data = body.model_dump(exclude_unset=True)
        if data.get("name") is not None:
            user_call(users.rename_device, s, ident, data["name"])
        if data.get("enabled") is not None:
            service.set_peer_enabled(s, ident, data["enabled"], cipher)
            kick(s, placed_nodes(s, p.instance_id))
        s.refresh(p)
        return device_json(p, s)

    @app.delete("/v1/devices/{ident}", dependencies=[Depends(auth)], status_code=204)
    def delete_device(ident: int, s: Session = Depends(db)):
        p = get_device(s, ident)
        nodes = placed_nodes(s, p.instance_id)
        service.remove_peer(s, ident, cipher)
        kick(s, nodes)
        return Response(status_code=204)

    @app.post("/v1/requests", dependencies=[Depends(auth)], status_code=201)
    def create_request(body: RequestIn, s: Session = Depends(db)):
        r = user_call(users.create_request, s, body.type, body.tg_id, body.username, body.first_name, body.last_name, body.requested_limit, instance_id=body.instance_id)
        return request_json(r)

    def request_json(r):
        return dict(instance_id=r.instance_id,instance_name=r.instance_name,id=r.id,type=r.type,status=r.status,tg_id=r.tg_id,username=r.username,first_name=r.first_name,last_name=r.last_name,requested_limit=r.requested_limit,previous_limit=r.previous_limit,admin_id=r.admin_id,admin_username=r.admin_username,requested_at=r.requested_at,decided_at=r.decided_at,notification_refs=r.notification_refs)

    @app.get("/v1/requests", dependencies=[Depends(auth)])
    def get_requests(status: str | None = None, type: str | None = None, username: str | None = None, limit: int = Query(100,ge=1,le=500), offset: int = Query(0,ge=0), s: Session = Depends(db)):
        return [request_json(r) for r in users.list_requests(s,status,type,username,limit,offset)]

    @app.get("/v1/requests/{ident}", dependencies=[Depends(auth)])
    def get_request(ident: int, s: Session = Depends(db)):
        r=s.get(UserRequest,ident)
        if not r: raise HTTPException(404,detail={"error":"not_found","detail":"request not found"})
        return request_json(r)

    @app.post("/v1/requests/{ident}/approve", dependencies=[Depends(auth)])
    def approve_request(ident: int, body: ApproveIn,
                        x_wgoctopus_notify: str | None = Header(default=None),
                        s: Session = Depends(db)):
        notify = bot_notifications.notify_for_approval(x_wgoctopus_notify, body.admin_tg_id)
        r=user_call(users.approve_request,s,ident,body.admin_tg_id,body.admin_username,body.default_limit,body.instance_ids,notify)
        return request_json(r)

    @app.post("/v1/requests/{ident}/decline", dependencies=[Depends(auth)])
    def decline_request(ident: int, body: DecisionIn, s: Session = Depends(db)):
        return request_json(user_call(users.decline_request,s,ident,body.admin_tg_id,body.admin_username,
                                      body.admin_tg_id is None))

    @app.put("/v1/requests/{ident}/refs", dependencies=[Depends(auth)])
    def request_refs(ident: int, body: RefsIn, s: Session = Depends(db)):
        return request_json(user_call(users.set_request_refs,s,ident,body.refs))

    @app.post("/v1/bot/notifications/claim", dependencies=[Depends(auth)])
    def bot_claim_notifications(limit: int = Query(1, ge=1, le=10), s: Session = Depends(db)):
        rows = bot_notifications.claim(s, limit)
        s.commit()  # the lease must be durable before the bot may send
        return [dict(id=r.id, tg_id=r.tg_id, username=r.username, language=r.language,
                     kind=r.kind, payload=r.payload, attempts=r.attempts)
                for r in rows]

    @app.post("/v1/bot/notifications/{ident}/ack", dependencies=[Depends(auth)])
    def bot_notification_ack(ident: int, body: NotificationAckIn, s: Session = Depends(db)):
        r, applied = bot_notifications.acknowledge(
            s, ident, body.attempts, ok=body.ok, error=body.error, permanent=body.permanent,
        )
        if not r: raise HTTPException(404, detail={"error":"not_found","detail":"notification not found"})
        if not applied:
            raise HTTPException(409, detail={"error":"stale","detail":"notification lease changed"})
        s.commit()
        return {"id": r.id, "status": r.status}

    @app.post("/v1/bot/notifications/replay", dependencies=[Depends(auth)])
    def bot_notification_replay(body: NotificationReplayIn, s: Session = Depends(db)):
        r = s.get(UserRequest, body.request_id)
        if not r: raise HTTPException(404, detail={"error":"not_found","detail":"request not found"})
        if r.type != "access" or r.status != "approved":
            raise HTTPException(409, detail={"error":"conflict","detail":"only approved access requests can be notified"})
        # Only requests approved by the Web UI (no Telegram admin) with matching
        # audit evidence can be replayed. Events retention may have pruned it.
        if r.admin_id is not None or not bot_notifications.has_web_approval_evidence(s, r):
            raise HTTPException(409, detail={"error":"conflict","detail":"no Web UI approval evidence"})
        username = users._request_username(r)
        user = s.scalar(select(User).where(User.tg_id == r.tg_id))
        if user is None or user.status != "enabled" or user.username != username:
            raise HTTPException(409, detail={"error":"conflict","detail":"applicant is not an active Telegram user"})
        row = bot_notifications.enqueue_access_approved(
            s, r, limit=user.config_limit, language=user.language,
        )
        if row is None:
            raise HTTPException(409, detail={"error":"conflict","detail":"notification could not be scheduled"})
        s.commit()
        return {"id": row.id, "status": row.status}

    return app
