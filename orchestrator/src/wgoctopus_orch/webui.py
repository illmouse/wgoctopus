"""Server-rendered admin UI: Jinja2 pages with HTMX fragments.

Pages authenticate with the session cookie only (never the static bearer token) and
never expose /v1 to cookie sessions; they call the same service functions as the API.
"""
import base64
import binascii
import ipaddress
import json
import os
import tempfile
from datetime import UTC, datetime, timedelta
from io import BytesIO
from pathlib import Path
from urllib.parse import parse_qs, urlencode

import httpx
import qrcode
from fastapi import HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from qrcode.image.svg import SvgPathImage
from sqlalchemy import String, cast, func, or_, select, text, tuple_
from sqlalchemy.exc import IntegrityError

from . import (
    agent_images,
    api_tokens,
    awgcps,
    awgparams,
    node_identity,
    service,
    service_users,
    settings_api,
    ssh_identity,
    ssh_keys,
    webauth,
)
from .backend import hop_link_details, hop_target
from .device_stats import format_bytes, handshake_age
from .i18n import NATIVE_NAMES, pick_language, set_language, t
from .i18n.en.fleet import (
    EVENT_DESCRIPTION_KEYS,
    NODE_CONFIG_HELP_KEYS,
    NODE_CONFIG_LABEL_KEYS,
    NODE_CONFIG_REASON_KEYS,
    NODE_CONNECTION_HELP_KEYS,
    NODE_CONNECTION_LABEL_KEYS,
)
from .models import (
    AgentImage,
    Event,
    EventSummary,
    FailoverProposal,
    HopLink,
    Instance,
    Node,
    NodeAddress,
    NodeIdentity,
    NodeObserved,
    Peer,
    Placement,
    Probe,
    ProvisionHandoff,
    ProvisionJob,
    SshKey,
    UserInstanceAccess,
    UserRequest,
    WebAccount,
)
from .peer_visibility import ordinary_peer
from .provision import ProvisionError
from .settings_registry import RANGES
from .topology import build_topology_snapshot

HERE = Path(__file__).parent
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}
PEER_PAGE = 50
WGEASY_IMPORT_MAX_BYTES = 8 * 1024 * 1024


def require_retry_for_pending_handoff(session, node_id, retry_of_job_id):
    handoff = session.get(ProvisionHandoff, node_id)
    if handoff and handoff.status == "pending" and retry_of_job_id is None:
        raise ProvisionError("unfinished handoff requires a retry of the latest failed or cancelled job")


def _begin_sqlite_outer_transaction(session):
    """Start SQLite's deferred BEGIN before the importer issues a SAVEPOINT.

    pysqlite emits BEGIN only for DML. If the first statement of an outer
    transaction is a SAVEPOINT, SQLite treats it as outermost and RELEASE
    commits it, so a failed import could not be rolled back.
    """
    if session.get_bind().dialect.name != "sqlite":
        return
    connection = session.connection().connection
    if connection is not None and not connection.dbapi_connection.in_transaction:
        session.execute(text("BEGIN"))


def failover_error(error):
    known = {
        "not_pending": lambda: t("py.proposal_already_decided"), "expired": lambda: t("py.proposal_expired"),
        "stale": lambda: t("py.proposal_stale"), "no_candidate": lambda: t("py.no_healthy_candidate"),
        "not_found": lambda: t("py.proposal_not_found"),
    }
    return known[error]() if error in known else error


def nav_items(role):
    if role == "user":
        return [("/ui/", t("py.nav_dashboard")), ("/ui/instances", t("py.nav_instances")),
                ("/ui/devices", t("py.nav_devices"))]
    items = [("/ui/", t("py.nav_dashboard")), ("/ui/nodes", t("py.nav_nodes")), ("/ui/instances", t("py.nav_instances")),
             ("/ui/failover", t("py.nav_failover")), ("/ui/requests", t("py.nav_requests"))]
    if webauth.has_role(role, "operator"):
        items += [("/ui/users", t("py.nav_users")), ("/ui/devices", t("py.nav_devices"))]
    if role == "admin":
        items.append(("/ui/agent-images", t("agent_images.title")))
    # Settings is the single entry point for configuration and administration tools.
    items.append(("/ui/settings", t("py.nav_settings")))
    return items


LIST_PAGE = 50
QUEUE_PREVIEW = 3
EVENT_PAGE = 100
EVENT_PERIOD_DAYS = {"1d": 1, "7d": 7, "30d": 30}
EVENT_PERIODS = ("1d", "7d", "30d", "all")
EVENT_SORTS = ("ts", "kind", "subject")
FAILOVER_STATES = ("pending", "executed", "rejected", "expired", "cancelled", "failed")
REQUEST_STATES = ("pending", "approved", "declined")
STATE_CLASS = {"IN_SYNC": "ok", "SYNCING": "warn", "BLOCKED_PINNED": "warn",
               "DISABLED": "muted", "UNKNOWN": "muted",
               "succeeded": "ok", "running": "warn", "queued": "warn", "failed": "bad", "cancelled": "muted",
               "ok": "ok", "pending": "muted", "skipped": "muted",
               "executed": "ok", "rejected": "muted", "expired": "muted", "approved": "ok", "declined": "muted"}
ACTIVE_JOB = ("queued", "running")


def as_utc(value):
    """SQLite drops tzinfo; naive datetimes are stored as UTC."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def fmt_ts(value):
    return as_utc(value).strftime("%Y-%m-%d %H:%M:%S UTC") if isinstance(value, datetime) else "-"


def iso_utc(value):
    if not isinstance(value, datetime):
        return ""
    return as_utc(value).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_env():
    env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
    env.filters["ts"] = fmt_ts
    env.filters["iso_utc"] = iso_utc
    env.filters["age"] = handshake_age
    env.filters["bytes"] = format_bytes
    env.globals["t"] = t
    return env


def node_identity_view(session, item):
    if item.get("mgmt_mode") == "pull":
        return None
    node = session.get(Node, item["id"])
    identity = session.get(NodeIdentity, item["id"])
    status = node_identity.identity_status(node, identity)
    status["code"] = None if status["trusted"] else ssh_identity.identity_failure(node, identity).code
    return status


IDENTITY_UI = {
    "identity_approval_required": "SSH host identity approval is required; no approved key is stored.",
    "identity_observation_required": "SSH host key observation is missing.",
    "identity_mismatch": "The observed SSH host key differs from the approved key.",
    "identity_changed": "The SSH address or identity has changed since verification.",
}


def node_status_labels(node):
    observed = node.get("observed") or {}
    reconciler = node.get("reconciler") or {}
    identity = node.get("identity_status") or {}
    code = identity.get("code")
    connection = node.get("connection") or "unknown"
    connection = connection if connection in NODE_CONNECTION_LABEL_KEYS else "unknown"
    state = reconciler.get("state") or observed.get("state") or "UNKNOWN"
    if state not in NODE_CONFIG_LABEL_KEYS:
        state = "UNKNOWN"
    reason = None
    outcome = reconciler.get("last_outcome")
    if isinstance(outcome, dict) and outcome.get("reasons"):
        reason = "; ".join(outcome["reasons"])
    detail = reconciler.get("last_outcome_detail") or {}
    reason = reason or IDENTITY_UI.get(detail.get("code"))
    reason = reason or observed.get("last_error")
    if not reason and state in NODE_CONFIG_REASON_KEYS:
        reason = t(NODE_CONFIG_REASON_KEYS[state])
    reason = reason or t("node.config.reason.unknown")
    config_key = NODE_CONFIG_LABEL_KEYS[state]
    identity_message = t(IDENTITY_UI[code]) if code in IDENTITY_UI else None
    recheck = identity.get("trusted") and detail.get("code") in IDENTITY_UI
    if recheck:
        reason = t("Last attempt: {reason} Host key approved; awaiting a new reconciliation result", reason=reason)
    return {
        "connection": t("SSH trust required") if identity_message else t("SSH recheck pending") if recheck else t(NODE_CONNECTION_LABEL_KEYS[connection]),
        "connection_help": identity_message or (t("The host key is approved. A new SSH attempt has not yet replaced the last identity failure; approval does not establish connectivity.") if recheck else t(NODE_CONNECTION_HELP_KEYS[connection])),
        "connection_key": "auth_failed" if identity_message else "unknown" if recheck else connection,
        "config": t(config_key, reason=reason) if config_key == "node.config.blocked" else t(config_key),
        "config_help": t(
            NODE_CONFIG_HELP_KEYS[state], reason=reason
        ) if config_key == "node.config.blocked" else t(NODE_CONFIG_HELP_KEYS[state]),
        "config_key": config_key,
        "config_reason": reason,
    }


def _id_name(session, model, ident, *, href=None):
    try:
        ident = int(ident)
    except (TypeError, ValueError):
        return None
    item = session.get(model, ident)
    if item is None:
        return None
    if model is Peer:
        return {"name": item.name, "url": f"/ui/instances/{item.instance_id}"}
    if model is Node:
        return {"name": item.name, "url": f"/ui/nodes/{item.id}"}
    if model is Instance:
        return {"name": item.name, "url": f"/ui/instances/{item.id}"}
    return {"name": str(item.id), "url": href}


def event_view(session, event):
    data = event.data or {}
    kind = event.kind
    subject = str(event.subject or "")
    resolved = None
    url = None

    if kind.startswith("failover."):
        proposal_id = data.get("proposal_id", subject)
        try:
            proposal = session.get(FailoverProposal, int(proposal_id))
        except (TypeError, ValueError):
            proposal = None
        if proposal:
            instance = session.get(Instance, proposal.instance_id)
            old_node = session.get(Node, proposal.from_node_id)
            new_node = session.get(Node, proposal.to_node_id)
            resolved = instance.name if instance else subject
            if kind == "failover.executed":
                data = {**data, "from_node_name": old_node.name if old_node else "—",
                        "to_node_name": new_node.name if new_node else "—"}
            url = "/ui/failover"
        elif data.get("instance_id"):
            found = _id_name(session, Instance, data["instance_id"])
            if found:
                resolved, url = found["name"], found["url"]
    elif kind.startswith("request.") or kind in {"web.request_approve", "web.request_decline"}:
        request_id = data.get("request_id", subject)
        try:
            request = session.get(UserRequest, int(request_id))
        except (TypeError, ValueError):
            request = None
        resolved = request.username or str(request.tg_id) if request else subject
        url = "/ui/requests"
    elif kind in {"placement.created", "hop_link.created", "hop_link.deleted"}:
        try:
            left, right = (int(value) for value in subject.split(":", 1))
        except (TypeError, ValueError):
            left = right = None
        if left is not None:
            if kind.startswith("hop_link."):
                first = _id_name(session, Node, left)
                second = _id_name(session, Instance, right)
                resolved = f"{second['name']} via {first['name']}" if first and second else subject
                url = second["url"] if second else None
            else:
                first = _id_name(session, Instance, left)
                second = _id_name(session, Node, right)
                resolved = f"{first['name']} on {second['name']}" if first and second else subject
                url = first["url"] if first else None
    elif kind.startswith("probe."):
        try:
            probe = session.get(Probe, int(subject))
        except (TypeError, ValueError):
            probe = None
        if probe:
            instance = session.get(Instance, probe.instance_id)
            hop = session.get(Node, probe.hop_id)
            resolved = f"{instance.name} via {hop.name}" if instance and hop else subject
            url = f"/ui/instances/{probe.instance_id}"

    # Audit events often carry the affected object separately from the actor subject.
    for key, model in (("peer_id", Peer), ("node_id", Node), ("instance_id", Instance)):
        if data.get(key) is not None and not kind.startswith(("failover.", "probe.")):
            found = _id_name(session, model, data[key])
            if found:
                resolved, url = found["name"], found["url"]
                break
    if resolved is None and kind.startswith(("node.", "push.", "reconcile.", "agent.")):
        found = _id_name(session, Node, subject)
        if found:
            resolved, url = found["name"], found["url"]
    if resolved is None and kind.startswith(("instance.", "peer.", "device.")):
        model = Instance if kind.startswith("instance.") else Peer
        found = _id_name(session, model, subject)
        if found:
            resolved, url = found["name"], found["url"]
    if resolved is None and kind in {"node.created", "instance.created"}:
        resolved = data.get("name")
    if resolved is None:
        resolved = subject if subject and subject != "-" else t("dashboard.subject_system")

    values = {
        "subject": resolved,
        "reason": data.get("error_kind", data.get("reason", "unknown")),
        "state": "enabled" if data.get("enabled") else "disabled",
        "mode": data.get("mode", "unknown"),
        "revision": data.get("revision", "?"),
        "username": data.get("username", "—"),
        "address": data.get("address", "—"),
        "instance": resolved,
        "from_node": data.get("from_node_name", data.get("from", "—")),
        "to_node": data.get("to_node_name", data.get("to", "—")),
        "version": data.get("version", "unknown"),
    }
    key = EVENT_DESCRIPTION_KEYS.get(kind)
    description = t(key, **values) if key else t("events.unknown", kind=kind)
    return {"ts": event.ts, "kind": kind, "description": description,
            "subject": resolved, "subject_url": url}


def event_cursor(event, sort="ts"):
    """Opaque keyset cursor.

    Time order keeps the legacy (iso timestamp, id) payload. Other orders store
    (sort, id); the next request looks the row up to recover its sort key, so an
    unbounded kind/subject string can never make the Next URL unparseable.
    """
    payload = [as_utc(event.ts).isoformat(), event.id] if sort == "ts" else [sort, event.id]
    raw = json.dumps(payload, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def parse_event_cursor(value):
    if not value or len(value) > 128:
        return None
    try:
        padded = value + "=" * (-len(value) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        if not isinstance(payload, list) or len(payload) not in (2, 3):
            return None
        if len(payload) == 3:  # short-lived cursor shape from before the id-only text cursor
            sort, raw_value, ident = payload
        elif isinstance(payload[0], str) and payload[0] in ("kind", "subject"):
            sort, raw_value, ident = payload[0], None, payload[1]
        else:  # legacy time cursor: [iso timestamp, id]
            sort, raw_value, ident = "ts", payload[0], payload[1]
        if not isinstance(sort, str) or sort not in EVENT_SORTS:
            return None
        if not isinstance(ident, int) or isinstance(ident, bool) or not 1 <= ident <= 2**63 - 1:
            return None
        if sort == "ts":
            if not isinstance(raw_value, str):
                return None
            key = as_utc(datetime.fromisoformat(raw_value))
        else:
            key = None
        return sort, key, ident
    except (ValueError, TypeError, OverflowError, binascii.Error, json.JSONDecodeError):
        return None


def mount(app, *, sessions, lookup, status, nodes, node_view, provision, instances, instance_view, peers_page, ops,
          failovers, failover_info, requests, bootstrap_info, save_failover_settings=None, crypto=None, kick=None,
          revoke_account=None, refresh_peer_stats=None, peer_stats=None, node_revisions=None,
          node_revision_diff=None, restore_node_revision=None, unpin_node=None, edit_node=None, enabled=lambda: True, password_locked=lambda username: False,
          env_token=lambda: None, allow_no_auth=False, live=None, readiness=None):
    """Register UI routes.

    `lookup(cookie)` returns a session info or None; `status(session)` is the fleet summary;
    `nodes(session)` lists node views, `node_view(session, id)` returns one or None;
    `provision()` returns the provisioning runner; `instances(session)`, `instance_view(session, id)` and
    `peers_page(session, id, limit, offset)` read instances and peers; `ops` holds the operations shared with
    the API (add_peer, set_enabled, remove_peer, config, switch, failover, approve, decline, bootstrap).
    `failovers(session, state, limit, offset)`, `failover_info()`, `requests(session, status, limit, offset)`
    and `bootstrap_info()` feed the failover, requests and bootstrap pages.
    """
    env = build_env()
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.middleware("http")
    async def web_gate(request: Request, call_next):
        # `enabled()` is read per request, so web_enabled can change without a restart.
        path = request.url.path
        if (not enabled() and (path in ("/", "/login", "/ui") or path.startswith(("/ui/", "/static/")))):
            return JSONResponse(status_code=404, content={"error": "not_found", "detail": {"error": "not_found"}})
        return await call_next(request)

    @app.middleware("http")
    async def language(request: Request, call_next):
        set_language(pick_language(request.cookies.get("lang"), request.headers.get("accept-language")))
        return await call_next(request)

    def render(template, request, info=None, status_code=200, **ctx):
        nav = nav_items(info.role if info else "")
        body = env.get_template(template).render(info=info, nav=nav, path=request.url.path, request=request, state_class=STATE_CLASS, languages=NATIVE_NAMES, **ctx)
        return HTMLResponse(body, status_code=status_code, headers=SECURITY_HEADERS)

    def message(request, info, status_code, text):
        return render("message.html", request, info, status_code=status_code, message=text)

    @app.get("/ui/users", include_in_schema=False)
    def users_page(request: Request):
        info, denied = check(request, "operator")
        if denied: return denied
        with sessions() as s:
            users = service_users.list_users(s)
            for user in users:
                user.instance_access = service_users.list_instance_access(s, user.username)
            available_instances = instances(s)
            counts = dict(s.execute(
                select(Peer.user_id, func.count(Peer.id)).group_by(Peer.user_id)
            ).all())
            for user in users:
                user.device_count = counts.get(user.id, 0)
        return render("users.html", request, info, users=users, available_instances=available_instances,
                      editable=info.role == "admin")

    @app.post("/ui/users/create", include_in_schema=False)
    async def users_create(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                role = form.get("role", "user")
                if role not in {"admin", "operator", "viewer", "user"}:
                    raise service_users.UserError("invalid", "invalid role")
                username = service_users.normalize_username(form.get("username", ""))
                tg_id = int(form["tg_id"]) if form.get("tg_id") else None
                web_enabled = form.get("web_enabled") == "on"
                if role == "admin" and tg_id is None and not web_enabled:
                    raise service_users.UserError("invalid", "admin requires a linked identity")
                user = service_users.ensure_user(
                    s, username, role="user", tg_id=tg_id,
                    config_limit=int(form.get("config_limit", "3")),
                )
                user.language = form.get("language") if form.get("language") in NATIVE_NAMES else None
                service_users.link_telegram_username(s, user, form.get("tg_username"))
                status = form.get("status", "enabled")
                if status not in {"enabled", "disabled"}:
                    raise service_users.UserError("invalid", "invalid status")
                user.status = status
                if status == "disabled":
                    service._event(s, "user.disabled", user.username)
                if web_enabled:
                    password = form.get("password", "")
                    if password:
                        webauth.create_account(s, username, password, role)
                    elif user.source == "oidc":
                        user.web_enabled = True
                        webauth._event(s, "web_account.updated", user.username, {"source": "oidc"})
                    else:
                        raise webauth.WebAuthError("weak_password")
                if role != user.role:
                    service_users.set_role(s, username, role)
            return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)
        except (ValueError, service_users.UserError, webauth.WebAuthError, IntegrityError):
            return message(request, info, 400, t("py.invalid_user_details"))

    @app.post("/ui/users/{username}/update", include_in_schema=False)
    async def users_update(username: str, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            kick_ids = []
            revoke_web = False
            with sessions.begin() as s:
                user = service_users.get_user(s, username)
                if not user: return message(request, info, 404, t("py.user_not_found"))
                if form.get("password") and user.web_enabled and password_locked(user.username):
                    return message(request, info, 409, t("py.password_locked_by_env"))
                if form.get("tg_id", ""):
                    user.tg_id = int(form["tg_id"])
                service_users.link_telegram_username(s, user, form.get("tg_username"))
                user.language = form.get("language") if form.get("language") in NATIVE_NAMES else None
                new_username = service_users.normalize_username(form.get("username", user.username))
                if new_username != user.username:
                    old_username = user.username
                    if service_users.get_user(s, new_username):
                        raise service_users.UserError("conflict", "username already exists")
                    user.username = new_username
                    s.query(Peer).filter(Peer.user_id == user.id).update({Peer.owner: new_username})
                    s.query(UserRequest).filter(UserRequest.username == old_username).update({UserRequest.username: new_username})
                    service._event(s, "user.renamed", old_username, {"username": new_username})
                role = form.get("role", user.role)
                status = form.get("status", user.status)
                web_enabled = form.get("web_enabled") == "on"
                if user.id == info.account_id and (
                    role != "admin" or status != "enabled" or not web_enabled
                ):
                    return message(request, info, 400, t("py.you_cannot_disable_or_demote"))
                if role != user.role:
                    if user.web_enabled:
                        webauth.set_role(s, user, role)
                    service_users.set_role(s, user.username, role)
                password = form.get("password", "")
                if password:
                    webauth.set_password(s, user, password)
                    revoke_web = True
                if web_enabled != user.web_enabled:
                    if web_enabled and user.source == "local" and not user.password_hash and not password:
                        raise webauth.WebAuthError("weak_password")
                    if user.source == "oidc":
                        user.web_enabled = web_enabled
                        webauth._event(s, "web_account.updated", user.username, {"source": "oidc"})
                    else:
                        webauth.set_enabled(s, user, web_enabled)
                    revoke_web = revoke_web or not web_enabled
                service_users.set_limit(s, user.username, int(form.get("config_limit", str(user.config_limit))))
                if status != user.status:
                    kick_ids = s.scalars(select(Peer.instance_id).where(Peer.user_id == user.id)).all()
                    if status == "disabled": service_users.disable_user(s, user.username, info.username, crypto=crypto)
                    elif status == "enabled": service_users.enable_user(s, user.username, crypto=crypto)
                    else: raise service_users.UserError("invalid", "invalid status")
                    revoke_web = revoke_web or status == "disabled"
                account_id = user.id
            if revoke_account and revoke_web: revoke_account(account_id)
            if kick and kick_ids: kick(list(set(kick_ids)))
            return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)
        except (ValueError, service_users.UserError, webauth.WebAuthError, IntegrityError):
            return message(request, info, 400, t("py.invalid_user_details"))

    @app.post("/ui/users/{username}/delete", include_in_schema=False)
    async def users_delete(username: str, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                user = service_users.get_user(s, username)
                if not user: raise service_users.UserError("not_found", "user not found")
                if user.id == info.account_id:
                    return message(request, info, 400, t("py.you_cannot_delete_your_own"))
                kick_ids = s.scalars(select(Peer.instance_id).where(Peer.user_id == user.id)).all()
                account_id, had_web_access = user.id, user.web_enabled
                service_users.delete_user(s, username, crypto=crypto)
            if revoke_account and had_web_access: revoke_account(account_id)
            if kick and kick_ids: kick(list(set(kick_ids)))
            return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)
        except service_users.UserError:
            return message(request, info, 400, t("py.user_cannot_be_deleted"))

    @app.post("/ui/instance-access/{username}/{instance_id}/{action}", include_in_schema=False)
    async def instance_access_change(username: str, instance_id: int, action: str, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                if action == "delete":
                    service_users.revoke_instance_access(s, username, instance_id)
                elif action in {"grant", "update"}:
                    raw_limit = form.get("device_limit", "").strip()
                    limit = int(raw_limit) if raw_limit else None
                    service_users.grant_instance_access(s, username, instance_id, limit)
                else:
                    return message(request, info, 404, t("py.invalid_instance_access"))
            if form.get("return_to") == "instance":
                return RedirectResponse(f"/ui/instances/{instance_id}", status_code=303, headers=SECURITY_HEADERS)
            return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)
        except (ValueError, service_users.UserError, IntegrityError):
            return message(request, info, 400, t("py.invalid_instance_access"))

    @app.post("/ui/instances/{instance_id}/access-grant", include_in_schema=False)
    async def instance_access_grant(instance_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            raw_limit = form.get("device_limit", "").strip()
            limit = int(raw_limit) if raw_limit else None
            with sessions.begin() as s:
                service_users.grant_instance_access(s, form.get("username", ""), instance_id, limit)
            return RedirectResponse(f"/ui/instances/{instance_id}", status_code=303, headers=SECURITY_HEADERS)
        except (ValueError, service_users.UserError, IntegrityError):
            return message(request, info, 400, t("py.invalid_instance_access"))

    @app.post("/ui/users/{username}/access-grant", include_in_schema=False)
    async def user_access_grant(username: str, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            raw_limit = form.get("device_limit", "").strip()
            limit = int(raw_limit) if raw_limit else None
            with sessions.begin() as s:
                service_users.grant_instance_access(s, username, int(form.get("instance_id", "")), limit)
            return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)
        except (ValueError, service_users.UserError, IntegrityError):
            return message(request, info, 400, t("py.invalid_instance_access"))

    @app.get("/ui/accounts", include_in_schema=False)
    def accounts_page(request: Request):
        _info, denied = check(request, "operator")
        if denied: return denied
        return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/accounts/{account_id}/update", include_in_schema=False)
    async def account_update(account_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        if account_id == info.account_id and (form.get("role") != "admin" or form.get("enabled") != "on"):
            return message(request, info, 400, t("py.you_cannot_disable_or_demote"))
        try:
            with sessions.begin() as s:
                account = s.get(WebAccount, account_id)
                if not account: return message(request, info, 404, t("py.account_not_found"))
                webauth.set_role(s, account, form.get("role", account.role))
                webauth.set_enabled(s, account, form.get("enabled") == "on")
            if revoke_account and form.get("enabled") != "on":
                revoke_account(account_id)
            return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)
        except webauth.WebAuthError:
            return message(request, info, 400, t("py.account_change_denied"))
    @app.post("/ui/accounts/create", include_in_schema=False)
    async def account_create(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                webauth.create_account(s, form.get("username", ""), form.get("password", ""),
                                       form.get("role", "viewer"))
            return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)
        except webauth.WebAuthError:
            return message(request, info, 400, t("py.invalid_account_details"))
    @app.post("/ui/accounts/{account_id}/password", include_in_schema=False)
    async def account_password(account_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                account = s.get(WebAccount, account_id)
                if not account: return message(request, info, 404, t("py.account_not_found"))
                if password_locked(account.username):
                    return message(request, info, 409, t("py.password_locked_by_env"))
                webauth.set_password(s, account, form.get("password", ""))
            if revoke_account: revoke_account(account_id)
            return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)
        except webauth.WebAuthError:
            return message(request, info, 400, t("py.password_reset_denied"))

    @app.post("/ui/accounts/{account_id}/delete", include_in_schema=False)
    async def account_delete(account_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        if account_id == info.account_id: return message(request, info, 400, t("py.you_cannot_delete_your_own"))
        try:
            with sessions.begin() as s:
                account = s.get(WebAccount, account_id)
                if not account: return message(request, info, 404, t("py.account_not_found"))
                webauth.delete_account(s, account)
            if revoke_account: revoke_account(account_id)
            return RedirectResponse("/ui/users", status_code=303, headers=SECURITY_HEADERS)
        except webauth.WebAuthError:
            return message(request, info, 400, t("py.account_deletion_denied"))

    @app.get("/ui/devices", include_in_schema=False)
    def devices_page(request: Request):
        info, denied = check(request, "user")
        if denied: return denied
        if info.role == "viewer":
            return message(request, info, 403, t("py.role_cannot_open_page", role=info.role))
        with sessions() as s:
            query = select(Peer, Instance.name).join(Instance, Peer.instance_id == Instance.id).where(
                ordinary_peer()
            )
            if info.role == "user":
                user = service_users.get_user(s, info.username)
                instance_ids = [i.id for i, _ in service_users.accessible_instances(s, info.username)]
                query = query.where(Peer.user_id == user.id, Peer.instance_id.in_(instance_ids))
                users = [user]
                available_instances = [item for item in instances(s) if item["id"] in instance_ids]
                for item in available_instances:
                    item["peer_count"] = s.scalar(select(func.count(Peer.id)).where(
                        Peer.user_id == user.id, Peer.instance_id == item["id"]
                    ))
            else:
                users = service_users.list_users(s)
                available_instances = instances(s)
            devices = s.execute(query.order_by(Peer.id).limit(500)).all()
            if refresh_peer_stats:
                refresh_peer_stats(s, [peer for peer, _name in devices])
            # Snapshot ORM rows into plain data after the refresh: render() runs
            # outside the session and must not touch (possibly expired) instances.
            stats_by_peer = {
                peer.id: peer_stats(s, peer.id) if peer_stats else {}
                for peer, _name in devices
            }
            devices = [
                ({"id": peer.id, "name": peer.name, "owner": peer.owner, "enabled": peer.enabled}, name)
                for peer, name in devices
            ]
            users = [{"username": u.username} for u in users]
        return render("devices.html", request, info, devices=devices, users=users,
                      instances=available_instances, stats_by_peer=stats_by_peer,
                      can_operate=webauth.has_role(info.role, "operator"))

    @app.post("/ui/devices/{peer_id}/owner", include_in_schema=False)
    async def device_owner(peer_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                peer = s.get(Peer, peer_id)
                if not peer: raise service_users.UserError("not_found", "peer not found")
                if peer.owner == service.PROBE_OWNER: raise service_users.UserError("forbidden", "reserved peer")
                owner = form.get("owner", "")
                user = service_users.get_user(s, owner) if owner else None
                if owner and not user: raise service_users.UserError("not_found", "owner not found")
                old_owner = peer.owner
                if user is None:
                    user = s.scalar(select(WebAccount).where(WebAccount.role == "admin").order_by(WebAccount.id))
                peer.owner = user.username
                peer.user_id = user.id
                s.add(Event(kind="device.owner_changed", subject=str(peer.id),
                            data={"from": old_owner, "to": peer.owner, "actor": info.username}))
                instance_id = peer.instance_id
            if kick: kick([instance_id])
            return RedirectResponse("/ui/devices", status_code=303, headers=SECURITY_HEADERS)
        except service_users.UserError:
            return message(request, info, 400, t("py.invalid_device_owner"))
    @app.post("/ui/devices/create", include_in_schema=False)
    async def device_create(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                peer = service_users.create_device(s, form.get("owner", ""), form.get("name", ""),
                                                   int(form.get("instance_id", "")), crypto=crypto)
                instance_id = peer.instance_id
            if kick: kick([instance_id])
            return RedirectResponse("/ui/devices", status_code=303, headers=SECURITY_HEADERS)
        except (ValueError, service_users.UserError):
            return message(request, info, 400, t("py.invalid_device_details"))
    @app.post("/ui/devices/{peer_id}/revoke", include_in_schema=False)
    async def device_revoke(peer_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied: return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")): return Response(status_code=403, headers=SECURITY_HEADERS)
        with sessions.begin() as s:
            peer = s.get(Peer, peer_id)
            if not peer or peer.owner == service.PROBE_OWNER: return message(request, info, 404, t("py.device_not_found"))
            ops.remove_peer(s, peer_id)
        return RedirectResponse("/ui/devices", status_code=303, headers=SECURITY_HEADERS)

    def actor(request):
        return lookup(request.cookies.get("wgoctopus_session"))

    def check(request, min_role="viewer", *, write=False, page=True):
        """Return (info, None) when allowed, else (None, response). Pages redirect/render, fragments use bare statuses."""
        info = actor(request)
        if not info:
            return None, RedirectResponse("/login", status_code=303, headers=SECURITY_HEADERS) if page else Response(status_code=401, headers=SECURITY_HEADERS)
        if not webauth.has_role(info.role, min_role):
            return None, message(request, info, 403, t("py.role_cannot_open_page", role=info.role)) if page else Response(status_code=403, headers=SECURITY_HEADERS)
        if write and not webauth.check_csrf(info, request.headers.get("x-csrf-token")):
            return None, Response(status_code=403, headers=SECURITY_HEADERS)
        return info, None

    @app.get("/", include_in_schema=False)
    def index(request: Request):
        return RedirectResponse("/ui/" if actor(request) else "/login", status_code=303, headers=SECURITY_HEADERS)

    @app.get("/login", include_in_schema=False)
    def login_page(request: Request):
        if actor(request):
            return RedirectResponse("/ui/", status_code=303, headers=SECURITY_HEADERS)
        return render("login.html", request, oidc=app.state.oidc_get() is not None)

    @app.get("/ui/topology", include_in_schema=False)
    def topology_page(request: Request):
        _info, denied = check(request, "viewer")
        if denied:
            return denied
        return RedirectResponse("/ui/#topology", status_code=303, headers=SECURITY_HEADERS)

    @app.get("/ui/topology/snapshot", include_in_schema=False)
    def topology_snapshot(request: Request):
        info, denied = check(request, "viewer", page=False)
        if denied:
            return denied
        with sessions() as session:
            snapshot = build_topology_snapshot(session, actor_role=info.role)
        # ProbeStatus has no evaluation timestamp; never pass it as runtime evidence.
        return JSONResponse(snapshot, headers=SECURITY_HEADERS)

    # dashboard
    def last_successful_sync(session, node_ids=None):
        """Latest recorded successful configuration apply (node.in_sync event).

        This is deliberately not ``NodeObserved.last_seen_at``: last contact is
        not a successful sync. ``EventSummary`` keeps the folded maximum after
        retention prunes the event; per-node scoping cannot use it, so it is
        omitted there and the fragment shows no timestamp instead of guessing.
        """
        query = select(func.max(Event.ts)).where(Event.kind == "node.in_sync")
        if node_ids is not None:
            subjects = [str(ident) for ident in node_ids]
            if not subjects:
                return None
            query = query.where(Event.subject.in_(subjects))
        stamps = []
        latest = session.scalar(query)
        if latest is not None:
            stamps.append(as_utc(latest))
        if node_ids is None:
            folded = session.scalar(select(EventSummary.max_ts).where(EventSummary.kind == "node.in_sync"))
            if folded is not None:
                stamps.append(as_utc(folded))
        return max(stamps) if stamps else None

    def process_readiness():
        """The probe /readyz uses: database access plus an encryption round-trip.

        ``app.state.readiness_probe`` overrides the injected probe so tests can
        exercise the not-ready path, which must match ``/readyz``.
        """
        probe = getattr(app.state, "readiness_probe", None) or readiness
        if probe is None:
            return None
        try:
            return bool(probe())
        except Exception:  # noqa: BLE001 - any probe failure means not ready
            return False

    def actionable_queue(session, role):
        """Bounded rows for decisions this role can take: failovers, then requests.

        Counts come from SQL and only the preview rows' names are fetched, so a
        full queue costs two small queries per section on each poll.
        """
        queue = {"failovers": [], "failovers_total": 0, "failovers_more": False,
                 "requests": [], "requests_total": 0, "requests_more": False}
        if webauth.has_role(role, "operator"):
            unexpired = (FailoverProposal.state == "pending",
                         FailoverProposal.expires_at > datetime.now(UTC))
            queue["failovers_total"] = session.scalar(
                select(func.count()).select_from(FailoverProposal).where(*unexpired)) or 0
            preview = list(session.scalars(
                select(FailoverProposal).where(*unexpired)
                .order_by(FailoverProposal.expires_at.asc(), FailoverProposal.id.asc())
                .limit(QUEUE_PREVIEW)))
            if preview:
                node_ids = ({p.hop_id for p in preview} | {p.from_node_id for p in preview}
                            | {p.to_node_id for p in preview})
                instance_ids = {p.instance_id for p in preview}
                node_names = dict(session.execute(
                    select(Node.id, Node.name).where(Node.id.in_(node_ids))).all())
                instance_names = dict(session.execute(
                    select(Instance.id, Instance.name).where(Instance.id.in_(instance_ids))).all())
                queue["failovers"] = [{
                    "id": p.id,
                    "instance": instance_names.get(p.instance_id, str(p.instance_id)),
                    "hop": node_names.get(p.hop_id, str(p.hop_id)),
                    "from_node": node_names.get(p.from_node_id, str(p.from_node_id)),
                    "to_node": node_names.get(p.to_node_id, str(p.to_node_id)),
                    "expires_at": as_utc(p.expires_at),
                } for p in preview]
            queue["failovers_more"] = queue["failovers_total"] > len(preview)
        if webauth.has_role(role, "admin"):
            # Deciding access or limit requests creates or changes users, so only admins queue them.
            queue["requests_total"] = session.scalar(
                select(func.count()).select_from(UserRequest)
                .where(UserRequest.status == "pending")) or 0
            preview = list(session.scalars(
                select(UserRequest).where(UserRequest.status == "pending")
                .order_by(UserRequest.id.desc()).limit(QUEUE_PREVIEW)))
            queue["requests"] = [{
                "id": r.id,
                "type": r.type,
                "username": r.username or f"tg {r.tg_id}",
                "requested_limit": r.requested_limit,
                "previous_limit": r.previous_limit,
            } for r in preview]
            queue["requests_more"] = queue["requests_total"] > len(preview)
        return queue

    def dashboard_data(info, *, tables=True):
        role = info.role
        process_ready = process_readiness()
        with sessions() as s:
            instance_items = []
            node_rows = []
            node_names = {}
            node_states = {}
            if role == "user":
                instance_ids = [i.id for i, _ in service_users.accessible_instances(s, info.username)]
                instance_items = [item for item in instances(s) if item["id"] in instance_ids]
                active_ids = {item["active_node_id"] for item in instance_items
                              if item["active_node_id"]}
                if tables:
                    user = service_users.get_user(s, info.username)
                    if user is not None:
                        for item in instance_items:
                            item["peer_count"] = s.scalar(select(func.count(Peer.id)).where(
                                Peer.user_id == user.id, Peer.instance_id == item["id"]
                            ))
                    if active_ids:
                        node_states = dict(s.execute(
                            select(NodeObserved.node_id, NodeObserved.state)
                            .where(NodeObserved.node_id.in_(active_ids))
                        ).all())
                        reconciler = getattr(app.state, "reconciler", None)
                        if reconciler and hasattr(reconciler, "status"):
                            node_states.update({
                                node_id: state.state.value
                                for node_id, state in reconciler.status().items() if node_id in active_ids
                            })
                last_sync = last_successful_sync(s, active_ids)
            else:
                if tables:
                    node_rows = nodes(s)
                    for item in node_rows:
                        item["identity_status"] = node_identity_view(s, item)
                        item["status_labels"] = node_status_labels(item)
                    node_names = {n["id"]: n["name"] for n in node_rows}
                    node_states = {
                        n["id"]: (n.get("reconciler") or {}).get("state")
                        or (n.get("observed") or {}).get("state") or "UNKNOWN"
                        for n in node_rows
                    }
                    instance_items = instances(s)
                last_sync = last_successful_sync(s)
            queue = actionable_queue(s, role)
            if tables:
                for item in instance_items:
                    active = item.get("active_node_id")
                    if not active:
                        key = "unassigned"
                        label = t("dashboard.instance_unassigned")
                        help_text = t("dashboard.instance_unassigned_help")
                    elif node_states.get(active) == "IN_SYNC":
                        key = "ready"
                        label = t("dashboard.instance_ready")
                        help_text = t("dashboard.instance_ready_help")
                    else:
                        key = "degraded"
                        label = t("dashboard.instance_degraded")
                        help_text = t("dashboard.instance_degraded_help")
                    item["dashboard_status"] = {"key": key, "label": label, "help": help_text}
            return {
                "process_ready": process_ready,
                "last_sync": last_sync,
                "queue": queue,
                "instances": instance_items,
                "nodes": node_rows,
                "node_names": node_names,
            }

    @app.get("/ui/", include_in_schema=False)
    def dashboard(request: Request):
        info, denied = check(request, "user")
        if denied:
            return denied
        topology = {}
        if webauth.has_role(info.role, "viewer"):
            from .i18n.en.topology import S
            with sessions() as session:
                topology["snapshot"] = build_topology_snapshot(session, actor_role=info.role)
            topology["topology_strings"] = {key.removeprefix("topology."): t(key) for key in S}
        return render("dashboard.html", request, info, **dashboard_data(info), **topology)

    @app.get("/ui/fragments/status", include_in_schema=False)
    def status_fragment(request: Request):
        info, denied = check(request, "user", page=False)
        return denied or render("_status.html", request, info, **dashboard_data(info, tables=False))

    # events: admin-only audit history, keyset paginated on (ts, id)
    def events_data(request):
        period = request.query_params.get("period", "all")
        if period not in EVENT_PERIODS:
            period = "all"
        q = (request.query_params.get("q") or "").strip()[:100]
        sort = request.query_params.get("sort") or "ts"
        if sort not in EVENT_SORTS:
            sort = "ts"
        direction = "asc" if request.query_params.get("dir") == "asc" else "desc"
        descending = direction == "desc"
        cursor = parse_event_cursor(request.query_params.get("cursor"))
        if cursor is not None and cursor[0] != sort:  # a cursor belongs to one sort order
            cursor = None
        retention_days = live.events_retention_days if live is not None else 7
        with sessions() as s:
            query = select(Event)
            days = EVENT_PERIOD_DAYS.get(period)
            if days is not None:
                query = query.where(Event.ts >= datetime.now(UTC) - timedelta(days=days))
            if q:
                like = f"%{q}%"
                query = query.where(or_(
                    cast(Event.id, String).ilike(like), Event.kind.ilike(like), Event.subject.ilike(like)
                ))
            if cursor is not None:
                _, key, ident = cursor
                if sort != "ts":
                    anchor = s.get(Event, ident)
                    if anchor is None:  # retention removed the cursor row: restart safely
                        cursor = None
                    else:
                        key = getattr(anchor, sort)
                if cursor is not None:
                    comparison = tuple_(Event.ts, Event.id) if sort == "ts" else tuple_(getattr(Event, sort), Event.id)
                    query = query.where(comparison < (key, ident) if descending else comparison > (key, ident))
            column = Event.ts if sort == "ts" else getattr(Event, sort)
            order = (column.desc(), Event.id.desc()) if descending else (column.asc(), Event.id.asc())
            rows = list(s.scalars(query.order_by(*order).limit(EVENT_PAGE + 1)))
            has_more = len(rows) > EVENT_PAGE
            rows = rows[:EVENT_PAGE]
            events = [event_view(s, event) for event in rows]
        next_url = None
        if has_more and rows:
            params = {"period": period, "sort": sort, "dir": direction,
                      "cursor": event_cursor(rows[-1], sort)}
            if q:
                params["q"] = q
            next_url = "/ui/events?" + urlencode(params)
        return {"events": events, "period": period, "periods": EVENT_PERIODS,
                "retention_days": retention_days, "next_url": next_url,
                "has_cursor": cursor is not None, "q": q, "sort": sort, "dir": direction}

    @app.get("/ui/events", include_in_schema=False)
    def events_page(request: Request):
        info, denied = check(request, "admin")
        return denied or render("events.html", request, info, **events_data(request))

    # nodes
    def nodes_data():
        with sessions() as s:
            items = nodes(s)
            for item in items:
                item["identity_status"] = node_identity_view(s, item)
                item["status_labels"] = node_status_labels(item)
            return {"nodes": items}

    @app.get("/ui/nodes", include_in_schema=False)
    def nodes_page(request: Request):
        info, denied = check(request)
        return denied or render("nodes.html", request, info, can_create=webauth.has_role(info.role, "admin"),
                                create_only=False, **nodes_data())
    def node_form_error(request, info, error, status_code=422):
        with sessions() as s:
            keys = ssh_keys.list_keys(s)
        return render("nodes.html", request, info, status_code=status_code, can_create=True,
                      create_only=True, nodes=[], form_error=error, ssh_keys=keys)
    @app.get("/ui/nodes/new", include_in_schema=False)
    def node_new_page(request: Request):
        info, denied = check(request, "admin")
        return denied or node_form_error(request, info, None, 200)
    @app.post("/ui/nodes/create", include_in_schema=False)
    async def node_create(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {key: values[0] for key, values in parse_qs(
            (await request.body()).decode("utf-8", "replace")
        ).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        def val(key, default=None):
            value = str(form.get(key, "")).strip()
            return value or default
        try:
            name = val("name")
            ssh_port = int(val("ssh_port", "22"))
            agent_port = int(val("agent_port", "18080"))
            mode, kind = val("mgmt_mode", "push"), val("kind", "awg")
            if not name or len(name) > 64 or not 1 <= ssh_port <= 65535 or not 1 <= agent_port <= 65535 \
                    or mode not in {"push", "pull", "auto"} or kind not in {"awg", "hop"}:
                raise ValueError
            wan, hop_ip, backend_ip = val("wan_interface"), val("hop_ip"), val("backend_ip")
            if kind == "hop":
                backend_ip = None
            else:
                wan = hop_ip = None
            for ip in (hop_ip, backend_ip):
                if ip and ipaddress.ip_address(ip).version != 4:
                    raise ValueError
            ssh_user = val("ssh_user")
            if not ssh_user and mode != "pull":
                return node_form_error(request, info, t("py.ssh_user_required"))
            ssh_key_id = int(val("ssh_key_id")) if val("ssh_key_id") else None
            if ssh_key_id is not None:
                with sessions() as s:
                    if s.get(SshKey, ssh_key_id) is None:
                        return node_form_error(request, info, t("py.unknown_ssh_key"))
            with sessions.begin() as s:
                node = service.create_node(
                    s, name, val("ssh_host", "-"), ssh_user or "pull", ssh_key_id=ssh_key_id,
                    ssh_port=ssh_port, mgmt_mode=mode,
                    ssh_private_key=val("ssh_private_key"), ssh_public_key=val("ssh_public_key"),
                    ssh_password=val("ssh_password"),
                    agent_port=agent_port, enabled=val("enabled") == "on",
                    kind=kind, crypto=crypto, wan_interface=wan, hop_ip=hop_ip, backend_ip=backend_ip,
                    provision_options={"harden": form.get("harden") == "on"},
                    addresses=[service.parse_address_line(line) for line in str(form.get("addresses", "")).splitlines() if line.strip()],
                )
                ident = node.id
            return Response(status_code=303, headers={**SECURITY_HEADERS, "Location": f"/ui/nodes/{ident}"})
        except (ValueError, TypeError):
            return node_form_error(request, info, t("py.check_the_node_name_ports"))

    @app.get("/ui/fragments/nodes", include_in_schema=False)
    def nodes_fragment(request: Request):
        info, denied = check(request, page=False)
        return denied or render("_nodes.html", request, info, **nodes_data())

    @app.get("/ui/nodes/{node_id}", include_in_schema=False)
    def node_page(node_id: int, request: Request, diff: int | None = None):
        info, denied = check(request)
        if denied:
            return denied
        return render_node(node_id, request, info, diff)

    def render_node(node_id, request, info, diff=None, scan=None):
        with sessions.begin() as s:
            node = node_view(s, node_id)
            handoff = s.get(ProvisionHandoff, node_id)
            pending_handoff = bool(handoff and handoff.status == "pending")
            if node:
                node["identity_status"] = node_identity_view(s, node)
            revisions = node_revisions(s, node_id) if node and node_revisions else []
            diff_changes = None
            if diff is not None and node_revision_diff and revisions:
                before = diff - 1
                diff_changes = node_revision_diff(s, node_id, before, diff)
        if node is None:
            return message(request, info, 404, t("py.node_not_found"))
        node["status_labels"] = node_status_labels(node)
        jobs = provision().list_jobs(node_id, 10)
        eligible_retry_id = None
        with sessions() as s:
            row = s.get(Node, node_id)
            active = s.scalar(select(ProvisionJob.id).where(
                ProvisionJob.node_id == node_id,
                ProvisionJob.state.in_(("queued", "running"))).limit(1))
            if not active:
                candidates = s.scalars(select(ProvisionJob).where(
                    ProvisionJob.node_id == node_id,
                    ProvisionJob.state.in_(("failed", "cancelled"))).order_by(ProvisionJob.id.desc()))
                for candidate in candidates:
                    try:
                        provision().validate_retry(s, row, candidate.id)
                    except ProvisionError:
                        continue
                    eligible_retry_id = candidate.id
                    break
            images = [agent_images.image_json(item) for item in s.scalars(
                select(AgentImage).order_by(AgentImage.created_at.desc())
            )]
        return render(
            "node.html", request, info, node=node, jobs=jobs, revisions=revisions, pending_handoff=pending_handoff,
            eligible_retry_id=eligible_retry_id,
            diff_revision=diff, diff_changes=diff_changes,
            agent_images=images, agent_delivery_default=provision().settings.agent_delivery_mode,
            can_provision=webauth.has_role(info.role, "admin"), scan=scan,
            reviewed_execution_enabled=os.getenv("WGOCTOPUS_REVIEWED_EXECUTION", "").lower() == "true",
        )

    async def identity_action(node_id, request, action):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        payload = None
        if action == "confirm":
            if form.get("verified") != "on":
                return message(request, info, 422, t("Independently verify the fingerprint before approval."))
            try:
                revision = int(form.get("revision", ""))
                fingerprint = str(form.get("candidate_fingerprint", ""))
                if revision < 0 or not fingerprint:
                    raise ValueError
            except (TypeError, ValueError):
                return message(request, info, 422, t("Invalid reviewed identity. Reload and verify again."))
            payload = {"revision": revision, "fingerprint": fingerprint}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://internal") as client:
            response = await client.post(
                f"/v1/nodes/{node_id}/identity/{action}", json=payload,
                headers={"cookie": request.headers.get("cookie", ""), "x-csrf-token": info.csrf},
            )
        if response.status_code == 409:
            return message(request, info, 409, t("SSH identity changed. Reload the node page and independently verify the fingerprint again."))
        if response.is_error:
            if action == "probe" and response.status_code == 422:
                detail = response.json().get("detail")
                if detail == "connection_refused":
                    return message(request, info, 422, t("SSH connection refused. Check that the SSH server is running and the port is correct."))
                if detail == "connection_timeout":
                    return message(request, info, 422, t("SSH connection timed out. Check host reachability and network rules."))
            return message(request, info, response.status_code, t("SSH identity action failed. Reload the node page and try again."))
        return RedirectResponse(f"/ui/nodes/{node_id}", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/nodes/{node_id}/identity/probe", include_in_schema=False)
    async def node_identity_probe(node_id: int, request: Request):
        return await identity_action(node_id, request, "probe")

    @app.post("/ui/nodes/{node_id}/identity/confirm", include_in_schema=False)
    async def node_identity_confirm(node_id: int, request: Request):
        return await identity_action(node_id, request, "confirm")

    @app.post("/ui/nodes/{node_id}/addresses/scan", include_in_schema=False)
    async def node_address_scan(node_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            scan = await provision().scan_addresses(node_id)
        except Exception as exc:  # noqa: BLE001
            scan = {"error": str(exc)[:300] or type(exc).__name__, "warnings": [], "unregistered": []}
        if scan is None:
            return message(request, info, 404, t("py.node_not_found"))
        return render_node(node_id, request, info, scan=scan)

    @app.post("/ui/nodes/{node_id}/addresses/discovered", include_in_schema=False)
    async def node_address_discovered(node_id: int, request: Request):
        def do(s, actor, form):
            service.add_node_address(s, node_id, {
                "address": form.get("address", ""), "prefix_len": int(form.get("prefix_len") or 0) or None,
                "interface": form.get("interface"), "mode": form.get("mode") or "static",
                "source": "discovered"}, actor=actor)
        return (await node_address_action(request, node_id, do))[0]

    @app.post("/ui/nodes/{node_id}/revisions/{revision}/restore", include_in_schema=False)
    async def node_revision_restore(node_id: int, revision: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                restore_node_revision(s, node_id, revision, info.username)
        except ValueError:
            return message(request, info, 404, t("node.revision_missing"))
        return RedirectResponse(f"/ui/nodes/{node_id}", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/nodes/{node_id}/protection", include_in_schema=False)
    async def node_protection(node_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        value = form.get("protected")
        if value not in ("true", "false"):
            return Response(status_code=422, headers=SECURITY_HEADERS)
        with sessions.begin() as s:
            node = s.get(Node, node_id)
            if node is None:
                return Response(status_code=404, headers=SECURITY_HEADERS)
            protected = value == "true"
            if node.protected != protected:
                node.protected = protected
                service._event(s, "web.node_protection", info.username,
                               {"node_id": node_id, "protected": protected})
        return RedirectResponse(f"/ui/nodes/{node_id}", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/nodes/{node_id}/unpin", include_in_schema=False)
    async def node_unpin(node_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                unpin_node(s, node_id, info.username)
        except ValueError:
            return message(request, info, 404, t("py.node_not_found"))
        return RedirectResponse(f"/ui/nodes/{node_id}", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/nodes/{node_id}/apply-dangerous", include_in_schema=False)
    async def node_apply_dangerous(node_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        reconciler = app.state.reconciler
        if reconciler is None:
            return message(request, info, 503, t("py.reconciler_unavailable"))
        try:
            outcome = await reconciler.apply_dangerous(node_id)
        except ValueError:
            return message(request, info, 404, t("py.node_not_found"))
        error = None if outcome.status.value == "ok" else (outcome.error or outcome.status.value)
        audit("web.node_apply_dangerous", info, {"node_id": node_id, "status": outcome.status.value})
        if error:
            return message(request, info, 409, error)
        return RedirectResponse(f"/ui/nodes/{node_id}", status_code=303, headers=SECURITY_HEADERS)

    async def node_address_action(request, node_id, action, *, keep_blank_values=False):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied, None, None
        form = {key: values[0] for key, values in parse_qs(
            (await request.body()).decode("utf-8", "replace"), keep_blank_values=keep_blank_values).items()}
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS), None, None
        try:
            with sessions.begin() as s:
                action(s, info.username, form)
        except service.AddressConflict as exc:
            return message(request, info, 409, str(exc)), None, None
        except (ValueError, TypeError) as exc:
            code = 404 if str(exc).startswith("unknown ") else 422
            return message(request, info, code, t("py.node_not_found") if code == 404 else t("node.address_invalid")), None, None
        return RedirectResponse(f"/ui/nodes/{node_id}", status_code=303, headers=SECURITY_HEADERS), info, form

    @app.post("/ui/nodes/{node_id}/addresses", include_in_schema=False)
    async def node_address_add(node_id: int, request: Request):
        def do(s, actor, form):
            prefix = str(form.get("prefix_len", "")).strip()
            service.add_node_address(s, node_id, {
                "address": form.get("address", ""), "prefix_len": int(prefix) if prefix else None,
                "interface": form.get("interface"), "mode": form.get("mode") or "static",
                "gateway": form.get("gateway")}, actor=actor)
        return (await node_address_action(request, node_id, do))[0]

    @app.post("/ui/nodes/{node_id}/addresses/{address_id}/delete", include_in_schema=False)
    async def node_address_delete(node_id: int, address_id: int, request: Request):
        return (await node_address_action(
            request, node_id, lambda s, actor, form: service.delete_node_address(s, node_id, address_id, actor=actor)))[0]

    @app.post("/ui/nodes/{node_id}/snat", include_in_schema=False)
    async def node_snat_set(node_id: int, request: Request):
        def do(s, actor, form):
            node = s.get(Node, node_id)
            if node is None:
                raise ValueError("unknown node")
            # Missing preserves the override; blank explicitly selects Auto.
            if "snat_ip" not in form:
                return
            snat = str(form["snat_ip"]).strip() or None
            if snat == node.snat_ip:
                return
            if snat:
                snat = str(ipaddress.ip_address(snat))
                service.check_node_snat(s, node_id, snat)
            if node.snat_ip != snat:
                node.snat_ip = snat
                s.flush()
                service.bump_revision(s, node_id, crypto, actor=actor, reason="snat_ip")
                if kick: kick([node_id])
        return (await node_address_action(request, node_id, do, keep_blank_values=True))[0]

    @app.post("/ui/nodes/{node_id}/edit", include_in_schema=False)
    async def node_edit(node_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode(), keep_blank_values=True).items()}
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        changes = {}
        for key in ("name", "ssh_host", "ssh_user", "wan_interface", "hop_ip", "backend_ip"):
            if key in form:
                changes[key] = str(form[key]).strip() or None
        for key in ("ssh_port", "agent_port"):
            if str(form.get(key, "")).strip():
                changes[key] = int(form[key])
        changes = {k: v for k, v in changes.items() if v is not None or k == "backend_ip"}
        try:
            with sessions.begin() as s:
                edit_node(s, node_id, changes)
        except HTTPException as exc:
            return message(request, info, exc.status_code, str(exc.detail))
        except (ValueError, TypeError) as exc:
            return message(request, info, 422, str(exc) or t("py.check_the_node_name_ports"))
        return Response(status_code=303, headers={**SECURITY_HEADERS, "Location": f"/ui/nodes/{node_id}"})

    @app.post("/ui/nodes/{node_id}/delete", include_in_schema=False)
    async def node_delete(node_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        if form.get("confirm") != "yes":
            return message(request, info, 400, t("py.confirm_node_deletion_first"))
        _, error = run(ops.delete_node, node_id)
        if error:
            return message(request, info, 409, error)
        audit("web.node_delete", info, {"node_id": node_id})
        return RedirectResponse("/ui/nodes", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/nodes/{node_id}/provision", include_in_schema=False)
    async def provision_start(node_id: int, request: Request, confirm: bool = False):
        info, denied = check(request, "admin", write=True, page=False)
        if denied:
            return denied
        if getattr(app.state, "observation_only", False):
            return message(request, info, 409, "Provisioning is disabled in observation-only mode.")
        form = await form_data(request)
        with sessions() as s:
            node = node_view(s, node_id)
        if node is None:
            return Response(status_code=404, headers=SECURITY_HEADERS)
        try:
            retry_value = form.get("retry_of_job_id", "")
            retry_of_job_id = int(retry_value) if retry_value else None
            options = None
            if retry_of_job_id is None:
                options = {key: form[key] for key in ("delivery_mode", "agent_image_id")
                           if form.get(key)}
            runner = provision()
            job_id = runner.create_job(node_id, options, confirm_protected=confirm,
                retry_of_job_id=retry_of_job_id, ui_inherit=True)
        except (ProvisionError, ValueError) as exc:
            return render("_error.html", request, info, text=str(exc))
        runner.run_in_background(job_id)
        with sessions.begin() as s:
            service._event(s, "web.provision_start", info.username, {"node_id": node_id, "job_id": job_id})
        return Response(status_code=204, headers={**SECURITY_HEADERS, "HX-Redirect": f"/ui/jobs/{job_id}"})

    @app.post("/ui/nodes/{node_id}/agent-update", include_in_schema=False)
    async def agent_update(node_id: int, request: Request, confirm: bool = False):
        info, denied = check(request, "admin", write=True, page=False)
        if denied:
            return denied
        if getattr(app.state, "observation_only", False):
            return message(request, info, 409, "Provisioning is disabled in observation-only mode.")
        form = await form_data(request)
        try:
            with sessions() as s:
                if s.get(Node, node_id) is None:
                    return Response(status_code=404, headers=SECURITY_HEADERS)
            preferences = {key: form[key] for key in ("agent_image_id", "delivery_mode")
                           if form.get(key)}
            job_id = provision().create_job(node_id, preferences,
                                            confirm_protected=confirm,
                                            preference_options=preferences,
                                            ui_inherit=True, ui_agent_update=True,
                                            audit_event="agent.update_started")
        except ProvisionError as exc:
            return render("_error.html", request, info, text=str(exc))
        provision().run_in_background(job_id)
        return Response(status_code=204, headers={**SECURITY_HEADERS, "HX-Redirect": f"/ui/jobs/{job_id}"})

    # provisioning jobs (logs are admin-only)
    @app.get("/ui/jobs/{job_id}", include_in_schema=False)
    def job_page(job_id: int, request: Request):
        info, denied = check(request, "admin")
        if denied:
            return denied
        job = provision().job_view(job_id)
        if job is None:
            return message(request, info, 404, t("py.job_not_found"))
        return render("job.html", request, info, job=job, active=ACTIVE_JOB)

    @app.get("/ui/fragments/jobs/{job_id}", include_in_schema=False)
    def job_fragment(job_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        job = provision().job_view(job_id)
        if job is None:
            return Response(status_code=404, headers=SECURITY_HEADERS)
        return render("_job.html", request, info, job=job, active=ACTIVE_JOB)

    @app.post("/ui/jobs/{job_id}/cancel", include_in_schema=False)
    def job_cancel(job_id: int, request: Request):
        info, denied = check(request, "admin", write=True, page=False)
        if denied:
            return denied
        runner = provision()
        if runner.job_view(job_id) is None:
            return Response(status_code=404, headers=SECURITY_HEADERS)
        if not runner.cancel(job_id):
            return render("_error.html", request, info, text=t("py.job_is_not_running"))
        with sessions.begin() as s:
            service._event(s, "web.provision_cancel", info.username, {"job_id": job_id})
        return Response(status_code=204, headers=SECURITY_HEADERS)

    # instances and peers
    def audit(kind, info, data):
        with sessions.begin() as s:
            service._event(s, kind, info.username, data)

    def audit_many(kind, info, rows):
        with sessions.begin() as s:
            for data in rows:
                service._event(s, kind, info.username, data)

    def run(op, *args, **kwargs):
        """Run an API operation in its own transaction; returns (result, error text)."""
        with sessions() as s:
            _begin_sqlite_outer_transaction(s)
            try:
                result = op(s, *args, **kwargs)
                s.commit()
                return result, None
            except HTTPException as exc:
                s.rollback()
                detail = exc.detail
                return None, str(detail.get("detail", detail.get("error")) if isinstance(detail, dict) else detail)
            except ValueError as exc:
                s.rollback()
                return None, str(exc)

    def refreshed(request, info, error):
        if error:
            return render("_error.html", request, info, text=error)
        return Response(status_code=204, headers={**SECURITY_HEADERS, "HX-Refresh": "true"})

    @app.get("/ui/instances", include_in_schema=False)
    def instances_page(request: Request):
        info, denied = check(request, "user")
        if denied:
            return denied
        with sessions() as s:
            available = instances(s)
            if info.role == "user":
                user = service_users.get_user(s, info.username)
                instance_ids = [i.id for i, _ in service_users.accessible_instances(s, info.username)]
                available = [i for i in available if i["id"] in instance_ids]
                for item in available:
                    item["peer_count"] = s.scalar(select(func.count(Peer.id)).where(
                        Peer.user_id == user.id, Peer.instance_id == item["id"]
                    ))
                node_names = {}
            else:
                node_names = {n["id"]: n["name"] for n in nodes(s)}
            return render("instances.html", request, info, instances=available, node_names=node_names,
                          can_create=webauth.has_role(info.role, "admin"), new_only=False)
    @app.get("/ui/instances/new", include_in_schema=False)
    def instance_new_page(request: Request):
        info, denied = check(request, "admin")
        if denied:
            return denied
        return render("instances.html", request, info, instances=[], node_names={},
                      can_create=True, new_only=True)
    @app.post("/ui/instances/create", include_in_schema=False)
    async def instance_create(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {key: values[0] for key, values in parse_qs(
            (await request.body()).decode("utf-8", "replace")
        ).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            name = str(form.get("name", "")).strip()
            port = int(form.get("listen_port", ""))
            if not 1 <= port <= 65535:
                raise ValueError
            version = form.get("awg_version", "3.1")
            mtu = int(form.get("mtu", "1280" if version in ("3.0", "3.1") else "1500"))
            obfuscation = json.loads(form["obfuscation_json"]) if form.get("obfuscation_json") else None
            if obfuscation is not None and any(f["severity"] == "error" for f in _awg_findings(obfuscation, version, mtu)):
                raise ValueError
            client_dns = str(form.get("client_dns", "")).strip() or None
            if client_dns:
                client_dns = service.validate_client_dns(client_dns)
            with sessions.begin() as s:
                instance = service.create_instance(
                    s, name, port,
                    str(form.get("address", "")).strip(),
                    obfuscation=obfuscation, mtu=mtu, awg_version=version,
                    endpoint_host=str(form.get("endpoint_host", "")).strip() or None,
                    client_dns=client_dns,
                    crypto=crypto,
                )
                ident = instance.id
            return Response(status_code=303, headers={**SECURITY_HEADERS, "Location": f"/ui/instances/{ident}"})
        except (ValueError, TypeError, json.JSONDecodeError):
            return render("instances.html", request, info, status_code=422, instances=[],
                          node_names={}, can_create=True, new_only=True,
                          form_error=t("py.check_the_instance_name_address"))

    @app.post("/ui/instances/generate", include_in_schema=False)
    async def instance_generate(request: Request):
        _info, denied = check(request, "admin", write=True, page=False)
        if denied:
            return denied
        try:
            from .api import AwgGenerateIn
            payload = AwgGenerateIn.model_validate(await request.json()).model_dump()
            version = payload.pop("awg_version")
            mtu = payload.pop("mtu") or (1280 if version in ("3.0", "3.1") else 1500)
            mimic_profile, mimic_host = payload.pop("mimic_profile"), payload.pop("mimic_host")
            payload.pop("version", None)
            fixed_s = {}
            for i in range(1, 5):
                value = payload.pop(f"s{i}")
                if value is not None:
                    fixed_s[f"s{i}"] = value
            payload["fixed_s"] = fixed_s
            values = awgparams.generate_obfuscation(version, mtu, **payload)
            if mimic_profile != "none":
                values.update(awgcps.generate_cps(mimic_profile, mtu=mtu, intensity=payload["intensity"], host=mimic_host))
            findings = _awg_findings(values, version, mtu)
            return JSONResponse({"obfuscation": values, "findings": findings}, headers=SECURITY_HEADERS)
        except (ValueError, TypeError, json.JSONDecodeError):
            return JSONResponse({"findings": [{"severity": "error", "field": "", "message": t("py.invalid_awg_generation_options")}]},
                                status_code=422, headers=SECURITY_HEADERS)

    @app.post("/ui/instances/validate", include_in_schema=False)
    async def instance_validate(request: Request):
        _info, denied = check(request, "admin", write=True, page=False)
        if denied:
            return denied
        try:
            from .api import AwgValidateIn
            payload = AwgValidateIn.model_validate(await request.json())
            findings = _awg_findings(payload.obfuscation, payload.awg_version, payload.mtu)
            return JSONResponse({"findings": findings}, headers=SECURITY_HEADERS)
        except (ValueError, TypeError):
            return JSONResponse({"findings": [{"severity": "error", "field": "", "message": t("py.invalid_validation_request")}]},
                                status_code=422, headers=SECURITY_HEADERS)

    def _awg_findings(values, version, mtu):
        if not isinstance(values, dict) or any(not isinstance(k, str) or not isinstance(v, (str, int, bool))
                                               for k, v in values.items()):
            return [{"severity": "error", "field": "obfuscation", "message": t("py.parameters_must_be_scalar")}]
        errors = awgparams.validate_obfuscation(values, mtu=mtu, version=version)
        errors += awgcps.validate_cps_chain({f"i{i}": values.get(f"i{i}", "") for i in range(1, 6)})
        collisions = [error for error in errors if "S collision" in error or "padded S sizes overlap" in error]
        errors = [error for error in errors if error not in collisions]
        warnings = (["s1-s4: S values collide; adjust them to avoid packet size collisions"] if collisions else [])
        if values.get("random_trailers") and version != "3.1":
            warnings.append(f"random_trailers: not supported by AWG {version}; requested setting was omitted")
        if values.get("random_trailers"):
            for i in range(1, 4):
                parts = str(values.get(f"h{i}", "")).split("-")
                if len(parts) == 2 and all(part.isdigit() for part in parts) and int(parts[1]) - int(parts[0]) > 10_000:
                    warnings.append("random_trailers: h1-h3 ranges wider than 10000 may cause packet loss; use narrow H ranges")
                    break
        if ("random_trailers" in values and "disable_cookies" in values
                and values["random_trailers"] != values["disable_cookies"]):
            warnings.append("random_trailers and disable_cookies are usually enabled together")
        findings = [{"severity": "error", "field": error.split(":", 1)[0] if ":" in error else "", "message": error}
                    for error in errors]
        findings.extend({"severity": "warning", "field": warning.split(":", 1)[0], "message": warning}
                        for warning in warnings)
        return findings

    @app.post("/ui/instances/import", include_in_schema=False)
    async def instance_import(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        try:
            from starlette.formparsers import MultiPartException, MultiPartParser

            max_body = 262_144 + 16_384
            if int(request.headers.get("content-length", "0") or 0) > max_body:
                return message(request, info, 413, t("py.configuration_file_exceeds_256_kib"))
            received = 0

            async def bounded_stream():
                nonlocal received
                async for chunk in request.stream():
                    received += len(chunk)
                    if received > max_body:
                        raise MultiPartException("request body exceeds the upload limit")
                    yield chunk

            try:
                form = await MultiPartParser(request.headers, bounded_stream(), max_files=1, max_fields=8).parse()
            except MultiPartException:
                return message(request, info, 413, t("py.configuration_file_exceeds_256_kib"))
            try:
                return await _import_instance_form(request, info, form)
            finally:
                await form.close()
        except (ValueError, TypeError, UnicodeDecodeError, IntegrityError):
            return message(request, info, 422, t("py.invalid_server_configuration_or_conflicting"))

    async def _import_instance_form(request, info, form):
        try:
            if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or str(form.get("_csrf", ""))):
                return Response(status_code=403, headers=SECURITY_HEADERS)
            upload = form.get("file") or form.get("config")
            raw = await upload.read(262_145) if hasattr(upload, "read") else b""
            if len(raw) > 262_144:
                return message(request, info, 413, t("py.configuration_file_exceeds_256_kib"))
            from .importer import ImportFailure, _count_warnings, parse_server_conf, validate_parsed
            parsed = parse_server_conf(raw.decode("utf-8"), strict=True)
            problems = validate_parsed(parsed)
            if problems:
                return JSONResponse(status_code=422, content={"detail": [
                    {"code": problem.code, "field": problem.field} for problem in problems
                ]}, headers=SECURITY_HEADERS)
            parsed.obfuscation = service.complete_import_obfuscation(parsed.obfuscation, parsed.mtu, parsed.awg_version)
            with sessions.begin() as s:
                _begin_sqlite_outer_transaction(s)
                instance = service.create_instance(
                    s, str(form.get("name", "")).strip(), parsed.listen_port, parsed.address,
                    private_key=parsed.private_key, obfuscation=parsed.obfuscation or None,
                    mtu=parsed.mtu, awg_version=parsed.awg_version,
                    endpoint_host=str(form.get("endpoint_host", "")).strip() or parsed.endpoint_host,
                    client_dns=", ".join(parsed.client_dns) if parsed.client_dns else None,
                    client_keepalive=parsed.client_keepalive,
                    client_allowed_ips=", ".join(parsed.client_allowed_ips) if parsed.client_allowed_ips else None,
                    crypto=crypto,
                )
                for peer in parsed.peers:
                    service.import_peer(s, instance.id, peer.name, public_key=peer.public_key,
                                        private_key=peer.private_key, preshared_key=peer.preshared_key,
                                        allowed_ip=peer.allowed_ip, enabled=peer.enabled, owner=peer.owner, crypto=crypto)
                ident = instance.id
            warnings = ", ".join(f"{w.code} ({w.count})" for w in _count_warnings(parsed.warnings)) or "none"
            return message(request, info, 201, t("py.imported_instance", link=f'<a href="/ui/instances/{ident}">{ident}</a>', warnings=warnings))
        except ImportFailure as error:
            return JSONResponse(status_code=422, content={"detail": [{"code": error.code}]},
                                headers=SECURITY_HEADERS)
        except (ValueError, TypeError, UnicodeDecodeError, IntegrityError):
            return message(request, info, 422, t("py.invalid_server_configuration_or_conflicting"))

    @app.post("/ui/instances/import/wgeasy", include_in_schema=False)
    async def instance_import_wgeasy(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        content_type = request.headers.get("content-type", "")
        if content_type.split(";", 1)[0].strip().lower() != "multipart/form-data":
            return message(request, info, 400, t("py.wgeasy_import_multipart_required"))
        if "boundary=" not in content_type.lower():
            return message(request, info, 400, t("py.wgeasy_import_malformed_multipart"))
        from starlette.formparsers import MultiPartException, MultiPartParser

        max_body = WGEASY_IMPORT_MAX_BYTES + 64 * 1024
        try:
            declared = int(request.headers.get("content-length", "0") or 0)
        except ValueError:
            declared = 0
        if declared > max_body:
            return message(request, info, 413, t("py.wgeasy_database_exceeds_limit"))
        received = 0

        async def bounded_stream():
            nonlocal received
            async for chunk in request.stream():
                received += len(chunk)
                if received > max_body:
                    raise MultiPartException("request body exceeds the upload limit")
                yield chunk

        try:
            form = await MultiPartParser(request.headers, bounded_stream(), max_files=1, max_fields=8).parse()
        except MultiPartException:
            if received > max_body:
                return message(request, info, 413, t("py.wgeasy_database_exceeds_limit"))
            return message(request, info, 400, t("py.wgeasy_import_malformed_multipart"))
        except (ValueError, TypeError):
            return message(request, info, 400, t("py.wgeasy_import_malformed_multipart"))
        try:
            return await _import_wgeasy_form(request, info, form)
        finally:
            await form.close()

    async def _import_wgeasy_form(request, info, form):
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or str(form.get("_csrf", ""))):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        name = str(form.get("name", "")).strip()
        action = str(form.get("action", "preview"))
        if action not in ("preview", "apply"):
            return message(request, info, 422, t("py.wgeasy_import_failed"))
        if action == "apply" and str(form.get("confirm", "")).lower() not in ("on", "true", "1", "yes"):
            return message(request, info, 409, t("py.wgeasy_import_confirmation"))
        if action == "apply" and not name:
            return message(request, info, 422, t("py.wgeasy_import_name_required"))
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            return message(request, info, 422, t("py.not_a_wgeasy_database"))
        from .importer import (
            ImportFailure,
            _count_warnings,
            apply_parsed,
            parse_wgeasy_db,
            validate_parsed,
        )

        with tempfile.TemporaryDirectory(prefix="wgoctopus-wgeasy-") as temporary:
            db_path = Path(temporary) / "wg-easy.db"
            written = 0
            try:
                descriptor = os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "wb") as target:
                    while True:
                        chunk = await upload.read(64 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > WGEASY_IMPORT_MAX_BYTES:
                            return message(request, info, 413, t("py.wgeasy_database_exceeds_limit"))
                        target.write(chunk)
            except OSError:
                return message(request, info, 500, t("py.wgeasy_import_failed"))
            with db_path.open("rb") as source:
                if source.read(16) != b"SQLite format 3\x00":
                    return message(request, info, 422, t("py.not_a_wgeasy_database"))

            def parse_and_validate():
                parsed = parse_wgeasy_db(db_path)
                return parsed, validate_parsed(parsed)

            try:
                parsed, problems = await run_in_threadpool(parse_and_validate)
            except ImportFailure as exc:
                return message(request, info, 422, t("py.wgeasy_import_invalid", code=exc.code))
            except Exception:  # noqa: BLE001 - untrusted SQLite must not leak parser details
                return message(request, info, 422, t("py.wgeasy_import_invalid", code="BAD_STRUCTURE"))
            if problems:
                codes = ", ".join(sorted({problem.code for problem in problems}))
                return message(request, info, 422, t("py.wgeasy_import_invalid", code=codes))
            warnings = ", ".join(f"{warning.code} ({warning.count})"
                                 for warning in _count_warnings(parsed.warnings)) or t("instances.wgeasy_no_warnings")
            enabled = sum(peer.enabled for peer in parsed.peers)
            if action == "preview":
                return message(request, info, 200, t(
                    "instances.wgeasy_preview_ok", peers=len(parsed.peers), enabled=enabled, warnings=warnings))

            def commit_import():
                # A local session in the worker thread; request sessions never cross threads.
                with sessions.begin() as session:
                    _begin_sqlite_outer_transaction(session)
                    conflict = session.scalar(select(Instance.id).where(
                        (Instance.name == name) | (Instance.listen_port == parsed.listen_port)))
                    if conflict is not None:
                        return None
                    return apply_parsed(session, parsed, name, crypto).id

            try:
                ident = await run_in_threadpool(commit_import)
            except IntegrityError:
                return message(request, info, 409, t("py.wgeasy_import_conflict"))
            except (ValueError, TypeError):
                return message(request, info, 422, t("py.check_the_instance_name_address"))
            except Exception:  # noqa: BLE001 - the transaction rolled back; keep errors value-free
                return message(request, info, 500, t("py.wgeasy_import_failed"))
            if ident is None:
                return message(request, info, 409, t("py.wgeasy_import_conflict"))
            try:
                audit("web.wgeasy_import", info, {
                    "instance_id": ident,
                    "peers": len(parsed.peers),
                    "peers_enabled": enabled,
                })
            except Exception:  # noqa: BLE001, S110 - audit is best-effort after the import committed
                pass
            return RedirectResponse(f"/ui/instances/{ident}", status_code=303, headers=SECURITY_HEADERS)

    def update_obfuscation(instance_id, request, info, payload, *, regenerate=False):
        if payload.get("confirm_break_clients") not in (True, "on", "true", "1"):
            return message(request, info, 409, t("py.confirmation_is_required_clients_will"))
        try:
            with sessions.begin() as s:
                instance = s.get(Instance, instance_id)
                if instance is None:
                    return Response(status_code=404, headers=SECURITY_HEADERS)
                version = str(payload.get("awg_version") or instance.awg_version)
                mtu = int(payload.get("mtu") or instance.mtu or 1280)
                if version not in ("2.0", "3.0", "3.1") or not 576 <= mtu <= 9000:
                    raise ValueError
                if regenerate:
                    values = awgparams.generate_obfuscation(version, mtu, str(payload.get("intensity", "medium")))
                else:
                    values = json.loads(payload.get("obfuscation_json", ""))
                    if (isinstance(values, dict) and "header_protection_key" not in values
                            and instance.obfuscation.get("header_protection_key")):
                        values["header_protection_key"] = instance.obfuscation["header_protection_key"]
                if any(f["severity"] == "error" for f in _awg_findings(values, version, mtu)):
                    raise ValueError
                mtu_changed = mtu != instance.mtu
                instance.obfuscation, instance.awg_version, instance.mtu = values, version, mtu
                node_ids = s.scalars(select(Placement.node_id).where(Placement.instance_id == instance_id)).all()
                for node_id in node_ids:
                    service.bump_revision(s, node_id, crypto)
                if mtu_changed:
                    service._bump_probe_runners(s, instance_id=instance_id, crypto=crypto)
                service._event(s, "instance.obfuscation.updated", str(instance_id), {"awg_version": version})
            if kick:
                kick(node_ids)
            return Response(status_code=303, headers={**SECURITY_HEADERS, "Location": f"/ui/instances/{instance_id}"})
        except (ValueError, TypeError, json.JSONDecodeError):
            return message(request, info, 422, t("py.invalid_obfuscation_parameters"))

    @app.post("/ui/instances/{instance_id}/obfuscation", include_in_schema=False)
    async def instance_obfuscation(instance_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {key: values[0] for key, values in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        return update_obfuscation(instance_id, request, info, form)

    @app.post("/ui/instances/{instance_id}/obfuscation/regenerate", include_in_schema=False)
    async def instance_obfuscation_regenerate(instance_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {key: values[0] for key, values in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        return update_obfuscation(instance_id, request, info, form, regenerate=True)

    @app.post("/ui/instances/{instance_id}/port", include_in_schema=False)
    async def instance_port(instance_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {key: values[0] for key, values in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            port = int(form.get("listen_port", ""))
            if not 1 <= port <= 65535:
                raise ValueError
            with sessions.begin() as s:
                instance = s.get(Instance, instance_id)
                if instance is None:
                    return Response(status_code=404, headers=SECURITY_HEADERS)
                if port != instance.listen_port:
                    instance.listen_port = port
                    node_ids = s.scalars(select(Placement.node_id).where(Placement.instance_id == instance_id)).all()
                    for node_id in node_ids:
                        service.bump_revision(s, node_id, crypto)
                    service._bump_hops(s, instance_id, crypto)
                    service._bump_probe_runners(s, instance_id=instance_id, crypto=crypto)
                    service._event(s, "instance.port.updated", str(instance_id), {"listen_port": port})
                else:
                    node_ids = []
            if kick and node_ids:
                kick(node_ids)
            return Response(status_code=303, headers={**SECURITY_HEADERS, "Location": f"/ui/instances/{instance_id}"})
        except (ValueError, TypeError):
            return message(request, info, 422, t("py.invalid_port"))

    @app.post("/ui/instances/{instance_id}/placements/{node_id}/bind", include_in_schema=False)
    async def placement_bind(instance_id: int, node_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {k: v[0] for k, v in parse_qs((await request.body()).decode("utf-8", "replace"), keep_blank_values=True).items()}
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            if "bind_ip" in form:
                with sessions.begin() as s:
                    changed = service.set_placement_bind(s, instance_id, node_id, form["bind_ip"] or None, crypto, actor=info.username)
                    hops = s.scalars(select(HopLink.hop_id).where(HopLink.instance_id == instance_id)).all() if changed else []
                if changed and kick:
                    kick(list({node_id, *hops}))
            return Response(status_code=303, headers={**SECURITY_HEADERS, "Location": f"/ui/instances/{instance_id}"})
        except (ValueError, TypeError) as exc:
            return message(request, info, 422, str(exc) or t("py.invalid_placement_details"))

    @app.post("/ui/instances/{instance_id}/placements", include_in_schema=False)
    async def placement_create(instance_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {key: values[0] for key, values in parse_qs(
            (await request.body()).decode("utf-8", "replace")
        ).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            node_id = int(form.get("node_id", ""))
            role = str(form.get("role", "active"))
            weight = int(form.get("weight", "1"))
            if role not in {"active", "standby"}:
                raise ValueError("role must be active or standby")
            if weight < 1:
                raise ValueError("weight must be at least 1")
            with sessions.begin() as s:
                placement = service.place(s, instance_id, node_id, role, weight, crypto)
                target_ids = [placement.node_id]
                if kick:
                    kick(target_ids)
            return Response(status_code=303, headers={**SECURITY_HEADERS, "Location": f"/ui/instances/{instance_id}"})
        except IntegrityError:
            return message(request, info, 409, t("py.placement_already_exists"))
        except ValueError as exc:
            return message(request, info, 422, str(exc) or t("py.invalid_placement_details"))
        except TypeError:
            return message(request, info, 422, t("py.invalid_placement_details"))

    @app.post("/ui/instances/{instance_id}/endpoint", include_in_schema=False)
    async def instance_endpoint(instance_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {key: values[0] for key, values in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                instance = s.get(Instance, instance_id)
                if instance is None:
                    raise ValueError("unknown instance")
                instance.endpoint_host = service.check_endpoint_host(s, instance_id, str(form.get("endpoint_host", "")).strip() or None)
            return Response(status_code=303, headers={**SECURITY_HEADERS, "Location": f"/ui/instances/{instance_id}"})
        except ValueError as exc:
            return message(request, info, 422, str(exc))

    @app.get("/ui/instances/{instance_id}", include_in_schema=False)
    def instance_page(instance_id: int, request: Request, offset: int = 0, q: str = "", status: str = "",
                      online: str = "", sort: str = "name", dir: str = "asc"):
        info, denied = check(request, "user")
        if denied:
            return denied
        offset = max(offset, 0)
        q = (q or "").strip()[:100]
        status = status if status in {"enabled", "disabled"} else ""
        online = online if online in {"online", "offline", "stale"} else ""
        sort = sort if sort in {"name", "owner", "address", "status", "online", "handshake", "rx", "tx", "created"} else "name"
        direction = "desc" if dir == "desc" else "asc"
        with sessions() as s:
            if info.role == "user":
                user = service_users.get_user(s, info.username)
                if not s.scalar(select(UserInstanceAccess.id).where(
                    UserInstanceAccess.user_id == user.id,
                    UserInstanceAccess.instance_id == instance_id,
                )):
                    return message(request, info, 404, t("py.instance_not_found"))
            instance = instance_view(s, instance_id)
            if instance is None:
                return message(request, info, 404, t("py.instance_not_found"))
            peers, total = peers_page(
                s, instance_id, PEER_PAGE, offset,
                info.username if info.role == "user" else None,
                q=q or None, status=status or None, online=online or None,
                sort=sort, direction=direction,
            )
            if info.role == "user":
                instance["peer_count"] = total
                all_nodes, node_names = [], {}
                hop_routes = []
                access_users = []
                access_candidates = []
            else:
                all_nodes = nodes(s)
                hop_routes = [dict(hop_link_details(s, link.hop_id, instance_id), hop_id=link.hop_id)
                              for link in s.scalars(select(HopLink).where(HopLink.instance_id == instance_id))]
                node_names = {n["id"]: n["name"] for n in all_nodes}
                access_users = service_users.list_instance_access_users(s, instance_id)
                access_candidates = service_users.list_users(s)
            placement_targets = {}
            for placement in instance["placements"]:
                node = s.get(Node, placement["node_id"])
                details = next((n for n in all_nodes if n["id"] == placement["node_id"]), {})
                placement_targets[placement["node_id"]] = {
                    "address": hop_target(node, placement.get("bind_ip")),
                    "source": "bind_ip" if placement.get("bind_ip") is not None else details.get("backend_ip_source", "missing"),
                }
            bind_addresses = {}
            if webauth.has_role(info.role, "admin"):
                for address in s.scalars(select(NodeAddress)):
                    try:
                        service.validate_placement_bind(s, address.node_id, address.address)
                    except ValueError:
                        continue
                    bind_addresses.setdefault(address.node_id, []).append(address.address)
            effective_network = []
            if info.role != "user":
                active_node = s.get(Node, instance["active_node_id"]) if instance["active_node_id"] else None
                for field in ("egress_interface", "snat_ip"):
                    override = getattr(active_node, field, None)
                    default = instance.get(field)
                    effective_network.append({
                        "field": field, "value": override or default,
                        "source": "node" if override else ("instance" if default else "automatic"),
                    })
        try:
            deleted = int(request.query_params.get("deleted") or 0)
        except ValueError:
            deleted = 0
        notice = t("peer.bulk_deleted", count=deleted) if deleted > 0 else None
        return render("instance.html", request, info, instance=instance, peers=peers, total=total, offset=offset, page_size=PEER_PAGE,
                      q=q, status=status, online=online, sort=sort, dir=direction,
                      effective_network=effective_network, bind_addresses=bind_addresses, placement_targets=placement_targets,
                      failover_settings=failover_info() if info.role != "user" else None,
                      hop_routes=hop_routes,
                      node_names=node_names, can_operate=webauth.has_role(info.role, "operator"),
                      can_create=webauth.has_role(info.role, "admin"), available_nodes=all_nodes,
                      access_users=access_users, access_candidates=access_candidates, notice=notice,
                      obfuscation_json=json.dumps({k: v for k, v in instance["obfuscation"].items()
                                                   if k != "header_protection_key_set"}, indent=2))

    @app.post("/ui/instances/{instance_id}/switch", include_in_schema=False)
    def instance_switch(instance_id: int, node_id: int, request: Request):
        info, denied = check(request, "operator", write=True, page=False)
        if denied:
            return denied
        _, error = run(ops.switch, instance_id, node_id)
        if not error:
            audit("web.switch", info, {"instance_id": instance_id, "to_node_id": node_id})
        return refreshed(request, info, error)

    @app.post("/ui/instances/{instance_id}/placements/{node_id}/delete", include_in_schema=False)
    def placement_delete(instance_id: int, node_id: int, request: Request):
        info, denied = check(request, "admin", write=True, page=False)
        if denied:
            return denied
        _, error = run(ops.remove_placement, instance_id, node_id)
        if not error:
            audit("web.placement_remove", info, {"instance_id": instance_id, "node_id": node_id})
        return refreshed(request, info, error)

    @app.post("/ui/instances/{instance_id}/network", include_in_schema=False)
    async def instance_network(instance_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = {key: values[0] for key, values in parse_qs(
            (await request.body()).decode("utf-8", "replace"), keep_blank_values=True).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                instance = s.get(Instance, instance_id)
                if instance is None:
                    raise ValueError("unknown instance")
                # Missing fields preserve their values; explicit blanks clear them.
                egress = (str(form["egress_interface"]).strip() or None
                          if "egress_interface" in form else instance.egress_interface)
                snat = (str(form["snat_ip"]).strip() or None
                        if "snat_ip" in form else instance.snat_ip)
                dns = instance.client_dns
                if "client_dns" in form:
                    dns_value = str(form["client_dns"]).strip()
                    dns = service.validate_client_dns(dns_value) if dns_value else None
                if egress and len(egress) > 15:
                    raise ValueError("egress_interface must be at most 15 characters")
                if snat and snat != instance.snat_ip:
                    ipaddress.ip_address(snat)
                    service.check_instance_snat(s, instance_id, snat)
                old_values = (instance.egress_interface, instance.snat_ip, instance.client_dns)
                new_values = (egress, snat, dns)
                node_ids = []
                if old_values != new_values:
                    instance.egress_interface, instance.snat_ip, instance.client_dns = new_values
                    node_ids = s.scalars(select(Placement.node_id).where(Placement.instance_id == instance_id)).all()
                    if old_values[:2] != new_values[:2]:
                        for node_id in node_ids:
                            service.bump_revision(s, node_id, crypto)
                    service._event(s, "instance.network.updated", str(instance_id), {"egress_interface": egress, "snat_ip": snat, "client_dns": dns})
            if kick and node_ids:
                kick(node_ids)
            return Response(status_code=303, headers={**SECURITY_HEADERS, "Location": f"/ui/instances/{instance_id}"})
        except ValueError as exc:
            return message(request, info, 422, str(exc))

    @app.post("/ui/instances/{instance_id}/delete", include_in_schema=False)
    async def instance_delete(instance_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        if form.get("confirm") != "yes":
            return message(request, info, 400, t("py.confirm_instance_deletion_first"))
        _, error = run(ops.delete_instance, instance_id)
        if error:
            return message(request, info, 409, error)
        audit("web.instance_delete", info, {"instance_id": instance_id})
        return RedirectResponse("/ui/instances", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/instances/{instance_id}/peers", include_in_schema=False)
    async def peer_add(instance_id: int, request: Request):
        info, denied = check(request, "operator", write=True, page=False)
        if denied:
            return denied
        form = parse_qs((await request.body()).decode("utf-8", "replace"))
        name = (form.get("name") or [""])[0].strip()
        owner = (form.get("owner") or [""])[0].strip() or None
        if not name:
            return render("_error.html", request, info, text=t("py.peer_name_is_required"))
        result, error = run(ops.add_peer, instance_id, name, owner)
        if error:
            return render("_error.html", request, info, text=error)
        audit("web.peer_add", info, {"instance_id": instance_id, "peer_id": result["id"]})
        response = render("_peer_row_created.html", request, info, peer=result,
                          can_operate=webauth.has_role(info.role, "operator"))
        response.headers.update({"HX-Retarget": "#peer-rows", "HX-Reswap": "afterbegin",
                                 "HX-Trigger": "peerAdded"})
        return response

    @app.post("/ui/instances/{instance_id}/peers/delete", include_in_schema=False)
    async def peers_bulk_delete(instance_id: int, request: Request):
        info, denied = check(request, "user", page=False)
        if denied:
            return denied
        if info.role == "viewer":
            return Response(status_code=403, headers=SECURITY_HEADERS)
        form = parse_qs((await request.body()).decode("utf-8", "replace"))
        flat = {key: values[0] for key, values in form.items()}
        if not valid_csrf(request, info, flat):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            peer_ids = [int(value) for value in form.get("peer_ids", [])]
            offset = max(int(flat.get("offset") or 0), 0)
        except ValueError:
            return message(request, info, 400, t("py.invalid_peer_selection"))
        if not peer_ids:
            return message(request, info, 400, t("peer.bulk_none_selected"))
        result, error = run(ops.remove_peers, instance_id, peer_ids,
                            info.username if info.role == "user" else None)
        if error:
            return message(request, info, 404 if error == "unknown peer" else 400, error)
        peer_ids, node_ids = result
        audit_many("web.peer_delete", info, [{"peer_id": peer_id} for peer_id in peer_ids])
        if kick:
            kick(node_ids)
        with sessions() as s:
            total_query = select(func.count(Peer.id)).where(
                Peer.instance_id == instance_id,
                ordinary_peer(),
            )
            if info.role == "user":
                user = service_users.get_user(s, info.username)
                total_query = total_query.where(Peer.user_id == user.id)
            total = s.scalar(total_query) or 0
        last_offset = ((total - 1) // PEER_PAGE) * PEER_PAGE if total else 0
        offset = min(offset, last_offset)
        query = f"tab=peers&deleted={len(peer_ids)}" + (f"&offset={offset}" if offset else "")
        return RedirectResponse(f"/ui/instances/{instance_id}?{query}", status_code=303,
                                headers=SECURITY_HEADERS)

    def peer_permission(request, peer_id, *, write=False, page=False):
        info, denied = check(request, "user", write=write, page=page)
        if denied:
            return info, denied
        if info.role == "viewer":
            return info, message(request, info, 403, t("py.role_cannot_open_page", role=info.role)) if page else Response(status_code=403, headers=SECURITY_HEADERS)
        if info.role == "user":
            with sessions() as s:
                user = service_users.get_user(s, info.username)
                peer = s.get(Peer, peer_id)
                if not peer or peer.user_id != user.id:
                    return info, Response(status_code=404, headers=SECURITY_HEADERS)
        return info, None

    def api_tokens_view(request, info, status_code=200, reveal=None, error=None):
        with sessions() as s:
            tokens = api_tokens.list_tokens(s, env_token())
        return render("api_tokens.html", request, info, status_code=status_code, tokens=tokens, reveal=reveal, error=error)

    @app.get("/ui/api-tokens", include_in_schema=False)
    def api_tokens_page(request: Request):
        info, denied = check(request, "admin")
        if denied:
            return denied
        return api_tokens_view(request, info)

    @app.post("/ui/api-tokens", include_in_schema=False)
    async def api_token_create(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        raw_days = str(form.get("expires_in_days", "")).strip()
        try:
            days = int(raw_days) if raw_days else None
            with sessions.begin() as s:
                row, plaintext = api_tokens.create_token(s, str(form.get("name", "")), info.username, days)
                name = row.name
        except ValueError:
            return api_tokens_view(request, info, 422, error=t("api_tokens.invalid"))
        except api_tokens.TokenError as exc:
            key = {"conflict": "api_tokens.duplicate", "too_many_tokens": "api_tokens.too_many"}.get(exc.code, "api_tokens.invalid")
            return api_tokens_view(request, info, 409 if exc.code != "invalid" else 422, error=t(key))
        return api_tokens_view(request, info, reveal={"name": name, "token": plaintext})

    @app.post("/ui/api-tokens/{token_id}/revoke", include_in_schema=False)
    async def api_token_revoke(token_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                api_tokens.revoke_token(s, token_id, info.username, env_token(), allow_no_auth)
        except api_tokens.TokenError as exc:
            if exc.code == "not_found":
                return message(request, info, 404, t("api_tokens.not_found"))
            return api_tokens_view(request, info, 409, error=t("api_tokens.last_token"))
        return RedirectResponse("/ui/api-tokens", status_code=303, headers=SECURITY_HEADERS)

    SSH_KEY_ERRORS = {"invalid": ("ssh_keys.invalid", 422), "invalid_key": ("ssh_keys.invalid_key", 422),
                      "conflict": ("ssh_keys.duplicate", 409), "too_many_keys": ("ssh_keys.too_many", 409),
                      "locked": ("ssh_keys.locked", 409), "is_default": ("ssh_keys.is_default", 409),
                      "in_use": ("ssh_keys.in_use", 409), "no_key_file": ("ssh_keys.no_key_file", 409),
                      "not_found": ("ssh_keys.not_found", 404)}

    def ssh_keys_view(request, info, status_code=200, error=None, notice=None):
        snap = live.snapshot()
        with sessions() as s:
            keys = ssh_keys.list_keys(s, snap.ssh_default_key_id)
        return render("ssh_keys.html", request, info, status_code=status_code, keys=keys, error=error, notice=notice,
                      default_id=snap.ssh_default_key_id, locked=ssh_keys.default_locked(snap),
                      file_available=ssh_keys.env_file_available(snap), default_name=ssh_keys.DEFAULT_FILE_KEY_NAME)

    def ssh_keys_error(request, info, exc):
        key, status = SSH_KEY_ERRORS.get(exc.code, ("ssh_keys.invalid", 422))
        return ssh_keys_view(request, info, status, error=t(key))  # never echoes submitted key material

    async def ssh_key_form(request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return info, None, denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return info, None, Response(status_code=403, headers=SECURITY_HEADERS)
        return info, form, None

    @app.get("/ui/ssh-keys", include_in_schema=False)
    def ssh_keys_page(request: Request):
        info, denied = check(request, "admin")
        if denied:
            return denied
        return ssh_keys_view(request, info)

    @app.post("/ui/ssh-keys", include_in_schema=False)
    async def ssh_key_create(request: Request):
        info, form, denied = await ssh_key_form(request)
        if denied:
            return denied
        try:
            with sessions.begin() as s:
                if form.get("mode") == "import":
                    ssh_keys.import_key(s, str(form.get("name", "")), str(form.get("private_key", "")),
                                        str(form.get("passphrase", "")) or None, info.username, crypto)
                else:
                    ssh_keys.generate_key(s, str(form.get("name", "")), info.username, crypto)
        except ssh_keys.SshKeyError as exc:
            return ssh_keys_error(request, info, exc)
        return RedirectResponse("/ui/ssh-keys", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/ssh-keys/import-file", include_in_schema=False)
    async def ssh_key_import_file(request: Request):
        info, form, denied = await ssh_key_form(request)
        if denied:
            return denied
        try:
            with sessions.begin() as s:
                ssh_keys.import_env_file(s, str(form.get("name", "")).strip() or None, live.snapshot(),
                                         info.username, crypto)
        except ssh_keys.SshKeyError as exc:
            return ssh_keys_error(request, info, exc)
        return RedirectResponse("/ui/ssh-keys", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/ssh-keys/default", include_in_schema=False)
    async def ssh_key_default(request: Request):
        info, form, denied = await ssh_key_form(request)
        if denied:
            return denied
        raw = str(form.get("id", "")).strip()
        try:
            ssh_keys.set_default(live, int(raw) if raw else None, info.username)
        except ValueError:
            return ssh_keys_view(request, info, 422, error=t("ssh_keys.invalid"))
        except ssh_keys.SshKeyError as exc:
            return ssh_keys_error(request, info, exc)
        return RedirectResponse("/ui/ssh-keys", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/ssh-keys/{key_id}/delete", include_in_schema=False)
    async def ssh_key_delete(key_id: int, request: Request):
        info, _form, denied = await ssh_key_form(request)
        if denied:
            return denied
        try:
            with sessions.begin() as s:
                ssh_keys.delete_key(s, key_id, info.username, live.snapshot().ssh_default_key_id)
        except ssh_keys.SshKeyError as exc:
            return ssh_keys_error(request, info, exc)
        return RedirectResponse("/ui/ssh-keys", status_code=303, headers=SECURITY_HEADERS)

    def settings_group_order():
        return list(dict.fromkeys(entry["group"] for entry in settings_api.list_items(live)))

    def settings_default_section():
        # Administration is the shared landing page for every role that may open Settings.
        return "administration"

    def settings_sections(info):
        sections = [{"slug": "administration", "label": t("settings.section.administration")}]
        if webauth.has_role(info.role, "admin"):
            sections += [{"slug": group, "label": t("settings.group." + group)} for group in settings_group_order()]
        return sections

    def settings_view(request, info, status_code=200, error=None, notice=None, field_errors=None, entered=None,
                      section=None):
        items = settings_api.list_items(live)
        sections = settings_sections(info)
        allowed = {item["slug"] for item in sections}
        section = section or settings_default_section()
        section = section if section in allowed else settings_default_section()
        groups = {}
        if section != "administration":
            groups[section] = [entry for entry in items if entry["group"] == section]
            with sessions() as s:
                ssh_key_choices = [(k["id"], k["name"]) for k in ssh_keys.list_keys(s)]
        else:
            ssh_key_choices = []
        admin_links = []
        if section == "administration":
            boot = bootstrap_info()
            configured = bool(boot.get("configured"))
            admin_links.append({
                "href": "/ui/bootstrap", "title": t("settings.admin.bootstrap"),
                "description": t("settings.admin.bootstrap_hint"),
                "badge": t("settings.admin.configured") if configured else t("settings.admin.not_configured"),
                "badge_kind": "ok" if configured else "muted",
            })
            if webauth.has_role(info.role, "admin"):
                admin_links += [
                    {"href": "/ui/api-tokens", "title": t("settings.admin.api_tokens"),
                     "description": t("settings.admin.api_tokens_hint")},
                    {"href": "/ui/events", "title": t("settings.admin.events"),
                     "description": t("settings.admin.events_hint")},
                    {"href": "/ui/ssh-keys", "title": t("settings.admin.ssh_keys"),
                     "description": t("settings.admin.ssh_keys_hint")},
                ]
        return render("settings.html", request, info, status_code=status_code, groups=groups, error=error,
                      notice=notice, field_errors=field_errors or {}, entered=entered or {},
                      ssh_key_choices=ssh_key_choices, section=section, sections=sections,
                      admin_links=admin_links)

    def setting_error_text(exc):
        return {"locked_by_env": t("settings.locked_by_env"), "would_lock_out": t("settings.would_lock_out"),
                "not_editable": t("settings.not_editable"), "unknown_key": t("settings.unknown_key")}.get(
                    exc.code, t("settings.invalid"))

    async def save_settings(request, group, section=None):
        """Save changed fields of one group (group=None: every group) all-or-nothing."""
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        if group is not None and group not in settings_group_order():
            return message(request, info, 404, t("settings.unknown_section"))
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        body = (await request.body()).decode("utf-8", "replace")
        posted = parse_qs(body)
        # Preserve a deliberately cleared topic ID without changing other fields.
        thread = parse_qs(body, keep_blank_values=True).get("v.telegram_message_thread_id")
        if thread is not None:
            posted["v.telegram_message_thread_id"] = thread
        has_access = lambda: allow_no_auth or api_tokens.has_tokens(env_token(), sessions)
        errors, status, todo = {}, 200, []
        reverts = [it["key"] for it in settings_api.list_items(live)
                   if ("revert." + it["key"]) in posted and it["editable"] and (group is None or it["group"] == group)]
        for it in settings_api.list_items(live):
            if (group is not None and it["group"] != group) or not it["editable"] or it["key"] in reverts:
                continue
            values = posted.get("v." + it["key"])
            if values is None and it["key"] == "alert_kinds":
                values = []  # no checkbox ticked
            if values is None:
                continue
            value = ",".join(values) if it["key"] == "alert_kinds" else values[0]
            if it.get("secret"):
                changed = value != ""
            else:
                cur = it["value"]
                cur = ",".join(cur) if isinstance(cur, (list, tuple)) else ("" if cur is None else str(cur))
                changed = value.strip().lower() != cur.lower()
            if not changed:
                continue
            try:
                settings_api.check(it["key"], value, has_access)
                todo.append((it["key"], value))
            except settings_api.SettingError as exc:
                errors[it["key"]] = setting_error_text(exc)
                status = max(status, exc.status)
        if not errors:
            try:
                for key in reverts:
                    settings_api.revert(live, key, info.username)
                for key, value in todo:  # shortcut: a cross-key rejection at write time can leave earlier keys saved
                    settings_api.write(live, key, value, info.username, has_access)
            except settings_api.SettingError as exc:
                errors[key] = setting_error_text(exc)
                status = exc.status
        section = section or group or settings_default_section()
        if errors and group is None:
            try:
                section = settings_api.get_item(live, next(iter(errors)))["group"]
            except settings_api.SettingError:
                pass
        if errors:
            return settings_view(request, info, status, field_errors=errors, section=section, entered={
                k[2:]: v for k, v in posted.items() if k.startswith("v.")})
        query = urlencode({"section": section, "saved": "1"})
        return RedirectResponse(f"/ui/settings?{query}", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/settings-group/{group}", include_in_schema=False)
    async def settings_group_save(group: str, request: Request):
        return await save_settings(request, group, section=group)

    @app.post("/ui/settings-all", include_in_schema=False)
    async def settings_all_save(request: Request):
        return await save_settings(request, None)

    def requested_section(request):
        return request.query_params.get("section") or request.query_params.get("tab")

    @app.get("/ui/settings", include_in_schema=False)
    def settings_page(request: Request):
        info, denied = check(request, "viewer")
        if denied:
            return denied
        return settings_view(request, info, notice=request.query_params.get("saved") and t("settings.saved"),
                             section=requested_section(request))

    @app.get("/ui/settings/{section}", include_in_schema=False)
    def settings_section_page(section: str, request: Request):
        info, denied = check(request, "viewer")
        if denied:
            return denied
        return settings_view(request, info, notice=request.query_params.get("saved") and t("settings.saved"),
                             section=section)

    @app.get("/ui/profile", include_in_schema=False)
    def profile_page(request: Request):
        info, denied = check(request, "user")
        if denied:
            return denied
        return render("profile.html", request, info)

    @app.post("/ui/settings/{key}", include_in_schema=False)
    async def settings_save(key: str, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        has_access = lambda: allow_no_auth or api_tokens.has_tokens(env_token(), sessions)
        try:
            section = settings_api.get_item(live, key)["group"]
        except settings_api.SettingError:
            section = settings_default_section()
        try:
            if form.get("action") == "revert":
                settings_api.revert(live, key, info.username)
            else:
                # alert_kinds posts one checkbox per kind; every other key posts a single value
                values = parse_qs((await request.body()).decode("utf-8", "replace")).get("value", [""])
                value = ",".join(values) if key == "alert_kinds" else str(form.get("value", ""))
                settings_api.write(live, key, value, info.username, has_access)
        except settings_api.SettingError as exc:
            return settings_view(request, info, exc.status, error=f"{key}: {setting_error_text(exc)}", section=section)
        query = urlencode({"section": section, "saved": "1"})
        return RedirectResponse(f"/ui/settings?{query}", status_code=303, headers=SECURITY_HEADERS)

    @app.get("/ui/agent-images", include_in_schema=False)
    def agent_images_page(request: Request):
        info, denied = check(request, "admin")
        if denied:
            return denied
        with sessions() as s:
            images = [agent_images.image_json(item) for item in s.scalars(
                select(AgentImage).order_by(AgentImage.created_at.desc())
            )]
        return render("agent_images.html", request, info, images=images,
                      default_image=provision().settings.agent_image)

    @app.post("/ui/agent-images", include_in_schema=False)
    async def agent_image_upload(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await request.form()
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                await agent_images.save_upload(
                    s, form["archive"], provision().settings,
                    version=str(form.get("version", "")),
                    image_ref=str(form.get("image_ref", "")),
                    expected_image_id=str(form.get("expected_image_id", "")),
                )
        except (KeyError, ValueError) as exc:
            return message(request, info, 422, str(exc))
        return RedirectResponse("/ui/agent-images", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/agent-images/{ident}/activate", include_in_schema=False)
    async def agent_image_activate(ident: str, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        with sessions.begin() as s:
            items = s.scalars(select(AgentImage)).all()
            if not any(item.id == ident for item in items):
                return message(request, info, 404, t("py.agent_image_not_found"))
            for item in items:
                item.active = item.id == ident
        return RedirectResponse("/ui/agent-images", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/agent-images/{ident}/delete", include_in_schema=False)
    async def agent_image_delete(ident: str, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        with sessions.begin() as s:
            item = s.get(AgentImage, ident)
            if item is None:
                return message(request, info, 404, t("py.agent_image_not_found"))
            if agent_images.is_in_use(s, ident):
                return message(request, info, 409, t("agent_images.in_use"))
            path = agent_images.image_path(item, provision().settings)
            was_active = item.active
            s.delete(item)
            s.flush()
            if was_active:
                next_item = s.scalar(select(AgentImage).order_by(AgentImage.created_at.desc()).limit(1))
                if next_item:
                    next_item.active = True
            path.unlink(missing_ok=True)
        return RedirectResponse("/ui/agent-images", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/peers/{peer_id}/enabled", include_in_schema=False)
    def peer_enabled(peer_id: int, value: bool, request: Request):
        info, denied = peer_permission(request, peer_id, write=True)
        if not denied and not webauth.has_role(info.role, "operator") and info.role != "user":
            denied = Response(status_code=403, headers=SECURITY_HEADERS)
        if denied:
            return denied
        _, error = run(ops.set_enabled, peer_id, value)
        if not error:
            audit("web.peer_enabled", info, {"peer_id": peer_id, "enabled": value})
        return refreshed(request, info, error)

    @app.post("/ui/peers/{peer_id}/delete", include_in_schema=False)
    def peer_delete(peer_id: int, request: Request):
        info, denied = peer_permission(request, peer_id, write=True)
        if not denied and not webauth.has_role(info.role, "operator") and info.role != "user":
            denied = Response(status_code=403, headers=SECURITY_HEADERS)
        if denied:
            return denied
        _, error = run(ops.remove_peer, peer_id)
        if not error:
            audit("web.peer_delete", info, {"peer_id": peer_id})
            return Response(status_code=204, headers=SECURITY_HEADERS)
        return refreshed(request, info, error)

    @app.post("/ui/peers/{peer_id}/reissue", include_in_schema=False)
    def peer_reissue(peer_id: int, request: Request):
        info, denied = peer_permission(request, peer_id, write=True)
        if not denied and not webauth.has_role(info.role, "operator") and info.role != "user":
            denied = Response(status_code=403, headers=SECURITY_HEADERS)
        if denied:
            return denied
        _, error = run(ops.reissue, peer_id)
        if not error:
            audit("web.peer_reissue", info, {"peer_id": peer_id})
        return refreshed(request, info, error)

    @app.get("/ui/peers/{peer_id}", include_in_schema=False)
    def peer_page(peer_id: int, request: Request):
        info, denied = peer_permission(request, peer_id, page=True)
        if denied:
            return denied
        with sessions() as s:
            peer = s.get(Peer, peer_id)
            if not peer or peer.owner == service.PROBE_OWNER:
                return message(request, info, 404, "Peer not found")
            if refresh_peer_stats:
                refresh_peer_stats(s, [peer])
            stats = peer_stats(s, peer_id) if peer_stats else {}
            instance_name = s.get(Instance, peer.instance_id).name
            data = {"id": peer.id, "name": peer.name, "owner": peer.owner, "enabled": peer.enabled,
                    "allowed_ip": peer.allowed_ip, "created_at": peer.created_at, "instance_id": peer.instance_id}
            users = [{"username": u.username} for u in service_users.list_users(s)] if info.role == "admin" else []
        return render("peer.html", request, info, peer=data, stats=stats, instance_name=instance_name, users=users,
                      can_operate=webauth.has_role(info.role, "operator"))

    @app.post("/ui/peers/{peer_id}/rename", include_in_schema=False)
    async def peer_rename(peer_id: int, request: Request):
        info, denied = peer_permission(request, peer_id)
        if denied:
            return denied
        if not webauth.has_role(info.role, "operator") and info.role != "user":
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            body = (await request.body()).decode()
        except UnicodeDecodeError:
            return Response(status_code=400, headers=SECURITY_HEADERS)
        form = {k: v[0] for k, v in parse_qs(body).items()}
        if not webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf")):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            with sessions.begin() as s:
                service_users.rename_device(s, peer_id, (form.get("name") or "").strip())
        except service_users.UserError as exc:
            return message(request, info, 409 if exc.code == "conflict" else 404 if exc.code == "not_found" else 400,
                           t("peer_card.invalid_name") if exc.code == "invalid" else str(exc))
        audit("web.peer_rename", info, {"peer_id": peer_id})
        return RedirectResponse(f"/ui/peers/{peer_id}", status_code=303, headers=SECURITY_HEADERS)

    @app.get("/ui/peers/{peer_id}/config", include_in_schema=False)
    def peer_config(peer_id: int, request: Request):
        info, denied = peer_permission(request, peer_id, page=True)
        if denied:
            return denied
        text, error = run(ops.config, peer_id, actor=info.username)
        if error:
            return message(request, info, 404 if "unknown" in error else 409, error)
        return Response(text, media_type="text/plain", headers={**SECURITY_HEADERS, "Content-Disposition": f'attachment; filename="peer-{peer_id}.conf"'})

    @app.get("/ui/peers/{peer_id}/qr", include_in_schema=False)
    def peer_qr(peer_id: int, request: Request):
        info, denied = peer_permission(request, peer_id)
        if denied:
            return denied
        text, error = run(ops.config, peer_id, actor=info.username)
        if error:
            return Response(status_code=404 if "unknown" in error else 409, headers=SECURITY_HEADERS)
        image = qrcode.make(text, image_factory=SvgPathImage)
        output = BytesIO()
        image.save(output)
        return Response(output.getvalue(), media_type="image/svg+xml", headers=SECURITY_HEADERS)

    # failover proposals
    def pending_proposals():
        with sessions() as s:
            return failovers(s, "pending", 100, 0)[0]

    @app.get("/ui/failover", include_in_schema=False)
    def failover_page(request: Request, state: str = "", offset: int = 0, q: str = "", sort: str = "id", dir: str = "desc"):
        info, denied = check(request)
        if denied:
            return denied
        state, offset = (state if state in FAILOVER_STATES else ""), max(offset, 0)
        q = (q or "").strip()[:100]
        sort = sort if sort in {"id", "instance", "from_to", "state", "created", "decided", "by", "error"} else "id"
        direction = "desc" if dir == "desc" else "asc"
        with sessions() as s:
            history, total = failovers(s, state or None, LIST_PAGE, offset, q=q or None,
                                       sort=sort, direction=direction)
            node_names = {n.id: n.name for n in s.scalars(select(Node)).all()}
            instance_names = {i.id: i.name for i in s.scalars(select(Instance)).all()}
            probes = s.scalars(select(Probe).order_by(Probe.id)).all()
            links = s.scalars(select(HopLink).order_by(HopLink.hop_id, HopLink.instance_id)).all()
            links = [dict(hop_link_details(s, p.hop_id, p.instance_id), hop_id=p.hop_id,
                          hop=node_names.get(p.hop_id, p.hop_id),
                          instance=instance_names.get(p.instance_id, p.instance_id)) for p in links]
            node_rows, instance_rows = nodes(s), instances(s)
            probe_states = (app.state.reconciler.probe_statuses()
                            if app.state.reconciler and callable(getattr(app.state.reconciler, "probe_statuses", None))
                            else {})
        return render("failover.html", request, info, settings=failover_info(), proposals=pending_proposals(), history=history, total=total,
                      state=state, states=FAILOVER_STATES, offset=offset, page_size=LIST_PAGE,
                      q=q, sort=sort, dir=direction,
                      can_operate=webauth.has_role(info.role, "operator"),
                      can_admin=webauth.has_role(info.role, "admin"), nodes=node_rows, instances=instance_rows,
                      probes=[{"id": p.id, "hop": node_names.get(p.hop_id, p.hop_id),
                               "instance": instance_names.get(p.instance_id, p.instance_id),
                               "runner": node_names.get(p.runner_node_id, p.runner_node_id),
                               "status": getattr(getattr(probe_states.get(p.id), "state", "UNKNOWN"), "value",
                                                 getattr(probe_states.get(p.id), "state", "UNKNOWN"))} for p in probes],
                      links=links)

    @app.get("/ui/fragments/failover", include_in_schema=False)
    def failover_fragment(request: Request):
        info, denied = check(request, page=False)
        return denied or render("_failover_pending.html", request, info, proposals=pending_proposals(), can_operate=webauth.has_role(info.role, "operator"))

    def decide_failover(request, info, proposal_id, action):
        _, error = run(ops.failover, proposal_id, action, "web", info.username[:64])
        if not error:
            audit(f"web.failover_{action}", info, {"proposal_id": proposal_id})
        return refreshed(request, info, failover_error(error))

    async def form_data(request):
        return {key: values[0] for key, values in parse_qs((await request.body()).decode("utf-8", "replace")).items()}

    def valid_csrf(request, info, form):
        return webauth.check_csrf(info, request.headers.get("x-csrf-token") or form.get("_csrf"))

    def failover_return(form, instance_id=None):
        try:
            target = int(form.get("return_instance", ""))
        except (TypeError, ValueError):
            return "/ui/failover"
        if instance_id is not None and target != instance_id:
            return "/ui/failover"
        with sessions() as s:
            if s.get(Instance, target) is None:
                return "/ui/failover"
        return f"/ui/instances/{target}?tab=overview"

    @app.post("/ui/failover/settings", include_in_schema=False)
    async def failover_settings_update(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        limits = {key: RANGES[f"failover_{key}"] for key in ("down_seconds", "proposal_ttl_seconds",
                                                             "cooldown_seconds", "eval_interval")}
        current = failover_info()
        values = {"mode": form.get("mode", current["mode"])}
        try:
            for key, (minimum, maximum) in limits.items():
                value = float(form.get(key, current[key]))
                if not minimum <= value <= maximum:
                    raise ValueError
                values[key] = value
            if values["mode"] not in {"off", "confirm", "auto"}:
                raise ValueError
            save_failover_settings(values)
            audit("web.failover_settings", info, values)
            return RedirectResponse(failover_return(form), status_code=303, headers=SECURITY_HEADERS)
        except (ValueError, TypeError):
            return message(request, info, 400, t("py.invalid_failover_settings"))

    @app.post("/ui/failover/links", include_in_schema=False)
    async def failover_link_create(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            hop_id, instance_id = int(form["hop_id"]), int(form["instance_id"])
            with sessions.begin() as s:
                service.create_hop_link(s, hop_id, instance_id, crypto)
            if kick:
                kick([hop_id])
            return RedirectResponse(failover_return(form, instance_id), status_code=303, headers=SECURITY_HEADERS)
        except (KeyError, ValueError, IntegrityError):
            return message(request, info, 400, t("py.invalid_or_duplicate_hop_link"))

    @app.post("/ui/failover/links/{hop_id}/{instance_id}/delete", include_in_schema=False)
    async def failover_link_delete(hop_id: int, instance_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        if form.get("confirm") != "yes":
            return message(request, info, 400, t("py.confirm_the_deletion_first"))
        with sessions.begin() as s:
            if not service.delete_hop_link(s, hop_id, instance_id, crypto):
                return message(request, info, 404, t("py.hop_link_not_found"))
        if kick:
            kick([hop_id])
        return RedirectResponse(failover_return(form, instance_id), status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/failover/probes", include_in_schema=False)
    async def failover_probe_create(request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        try:
            hop_id, instance_id, runner_id = int(form["hop_id"]), int(form["instance_id"]), int(form["runner_node_id"])
            with sessions.begin() as s:
                probe = service.create_probe(s, hop_id, instance_id, runner_id, crypto=crypto)
                runner_id, instance_id = probe.runner_node_id, probe.instance_id
                placed = s.scalars(select(Placement.node_id).where(Placement.instance_id == instance_id)).all()
            if kick:
                kick([runner_id, *placed])
            return RedirectResponse("/ui/failover", status_code=303, headers=SECURITY_HEADERS)
        except (KeyError, ValueError, IntegrityError):
            return message(request, info, 400, t("py.invalid_probe_configuration"))

    @app.post("/ui/failover/probes/{probe_id}/delete", include_in_schema=False)
    async def failover_probe_delete(probe_id: int, request: Request):
        info, denied = check(request, "admin", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        if form.get("confirm") != "yes":
            return message(request, info, 400, t("py.confirm_the_deletion_first"))
        with sessions.begin() as s:
            probe = s.get(Probe, probe_id)
            if not probe:
                return message(request, info, 404, t("py.probe_not_found"))
            runner_id, instance_id = probe.runner_node_id, probe.instance_id
            placed = s.scalars(select(Placement.node_id).where(Placement.instance_id == instance_id)).all()
            service.delete_probe(s, probe_id, crypto)
        if kick:
            kick([runner_id, *placed])
        return RedirectResponse("/ui/failover", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/failover/manual", include_in_schema=False)
    async def failover_manual(request: Request):
        info, denied = check(request, "operator", page=False)
        if denied:
            return denied
        form = await form_data(request)
        if not valid_csrf(request, info, form):
            return Response(status_code=403, headers=SECURITY_HEADERS)
        if form.get("confirm") != "yes":
            return message(request, info, 400, t("py.confirm_the_manual_failover_first"))
        try:
            instance_id, node_id = int(form["instance_id"]), int(form["node_id"])
        except (KeyError, ValueError):
            return message(request, info, 400, t("py.select_an_instance_and_target"))
        _, error = run(ops.switch, instance_id, node_id)
        if error:
            return message(request, info, 409, error)
        audit("web.failover_manual", info, {"instance_id": instance_id, "node_id": node_id})
        return RedirectResponse("/ui/failover", status_code=303, headers=SECURITY_HEADERS)

    @app.post("/ui/failovers/{proposal_id}/confirm", include_in_schema=False)
    def failover_confirm(proposal_id: int, request: Request):
        info, denied = check(request, "operator", write=True, page=False)
        return denied or decide_failover(request, info, proposal_id, "confirm")

    @app.post("/ui/failovers/{proposal_id}/reject", include_in_schema=False)
    def failover_reject(proposal_id: int, request: Request):
        info, denied = check(request, "operator", write=True, page=False)
        return denied or decide_failover(request, info, proposal_id, "reject")

    # access and limit requests (approving creates or changes users, so deciding is admin-only)
    @app.get("/ui/requests", include_in_schema=False)
    def requests_page(request: Request, status: str = "pending", offset: int = 0, q: str = "",
                      sort: str = "id", dir: str = "desc", request_id: int | None = None):
        info, denied = check(request)
        if denied:
            return denied
        status, offset = (status if status in REQUEST_STATES else "all"), max(offset, 0)
        q = (q or "").strip()[:100]
        sort = sort if sort in {"id", "type", "requester", "status", "requested", "decided"} else "id"
        direction = "desc" if dir == "desc" else "asc"
        if request_id is not None and not (0 < request_id < 2**63):
            request_id = None
        if request_id is not None:
            offset = 0
        with sessions() as s:
            rows, total = requests(s, None if status == "all" else status, LIST_PAGE, offset, q=q or None,
                                   sort=sort, direction=direction, request_id=request_id)
            available_instances = instances(s)
        return render("requests.html", request, info, requests=rows, total=total, status=status, states=REQUEST_STATES,
                      offset=offset, page_size=LIST_PAGE, can_decide=webauth.has_role(info.role, "admin"),
                      available_instances=available_instances, q=q, sort=sort, dir=direction,
                      focused_request_id=request_id, focused_missing=bool(request_id and not rows))

    @app.post("/ui/requests/{request_id}/approve", include_in_schema=False)
    async def request_approve(request_id: int, request: Request):
        info, denied = check(request, "admin", write=True, page=False)
        if denied:
            return denied
        form = parse_qs((await request.body()).decode("utf-8", "replace"))
        try:
            limit = int((form.get("default_limit") or ["3"])[0])
        except ValueError:
            limit = -2
        if limit < -1:
            return render("_error.html", request, info, text=t("py.device_limit_must_be_a"))
        try:
            instance_ids = list(dict.fromkeys(int(value) for value in form.get("instance_ids", [])))
        except ValueError:
            return render("_error.html", request, info, text=t("requests.invalid_instances"))
        _, error = run(ops.approve, request_id, limit, instance_ids)
        if not error:
            audit("web.request_approve", info, {"request_id": request_id, "default_limit": limit,
                                                "instance_ids": instance_ids})
        return refreshed(request, info, error)

    @app.post("/ui/requests/{request_id}/decline", include_in_schema=False)
    def request_decline(request_id: int, request: Request):
        info, denied = check(request, "admin", write=True, page=False)
        if denied:
            return denied
        _, error = run(ops.decline, request_id)
        if not error:
            audit("web.request_decline", info, {"request_id": request_id})
        return refreshed(request, info, error)

    # bootstrap (status for everyone, apply is admin-only and always uses the configured file)
    @app.get("/ui/bootstrap", include_in_schema=False)
    def bootstrap_page(request: Request):
        info, denied = check(request)
        if denied:
            return denied
        data = bootstrap_info()
        last = data.get("last_apply")
        if last:
            last = dict(last, at=datetime.fromtimestamp(last["at"], UTC))
        return render("bootstrap.html", request, info, boot=dict(data, last_apply=last), can_apply=webauth.has_role(info.role, "admin"))

    @app.post("/ui/bootstrap/apply", include_in_schema=False)
    def bootstrap_apply(request: Request, dry_run: bool = True):
        info, denied = check(request, "admin", write=True, page=False)
        if denied:
            return denied
        report, error = run(ops.bootstrap, dry_run)
        if error:
            return render("_error.html", request, info, text=error)
        audit("web.bootstrap_apply", info, {"dry_run": dry_run})
        return render("_bootstrap_result.html", request, info, report=report, dry_run=dry_run)
