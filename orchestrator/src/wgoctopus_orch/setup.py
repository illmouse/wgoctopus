"""First-run setup mode: create the first admin from the browser, guarded by a one-time token.

Setup is active only while the web UI is enabled and no usable local admin exists and no admin password is
configured. The token lives in memory and in ``<data_dir>/setup.token`` (mode 0600) and is logged once at start.
``admin_exists`` is the authority: the first request after an admin exists closes setup for good.
"""

import hmac
import logging
import os
import secrets
import threading
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy import select

from . import webauth
from .i18n import t
from .models import WebAccount
from .webui import SECURITY_HEADERS, build_env

log = logging.getLogger("wgoctopus.setup")
TOKEN_FILE = "setup.token"
CSRF_COOKIE = "wgoctopus_setup_csrf"
GLOBAL_KEY = "*global*"


def has_admin(session) -> bool:
    return session.scalar(select(WebAccount.id).where(
        WebAccount.source == "local", WebAccount.role == "admin", WebAccount.enabled.is_(True),
        WebAccount.web_enabled.is_(True), WebAccount.status == "enabled", WebAccount.password_hash.is_not(None)).limit(1)) is not None


def admin_exists(sessions) -> bool:
    with sessions() as session:
        return has_admin(session)


def token_path(data_dir) -> Path | None:
    return Path(data_dir) / TOKEN_FILE if data_dir else None


def remove_token_file(data_dir) -> None:
    path = token_path(data_dir)
    if path:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            log.warning("Could not remove %s (%s)", path, type(exc).__name__)


def write_token_file(path: Path, token: str) -> None:
    """Atomically (re)write the token file, mode 0600."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


class SetupState:
    def __init__(self):
        self.active = False
        self.token = None
        self.data_dir = None
        self.lock = threading.Lock()
        self.throttle = webauth.LoginThrottle()
        self.global_throttle = webauth.LoginThrottle(max_failures=20)

    def begin(self, sessions, *, web_enabled, password_configured, oidc_enabled, data_dir) -> bool:
        """Decide at start whether setup is needed; creates the token and announces it. Returns ``active``."""
        self.active, self.token, self.data_dir = False, None, data_dir
        self.throttle = webauth.LoginThrottle()
        self.global_throttle = webauth.LoginThrottle(max_failures=20)
        try:
            skip = not web_enabled or password_configured or oidc_enabled or admin_exists(sessions)
        except Exception as exc:  # noqa: BLE001 - an unreachable or unmigrated database must not stop startup
            log.error("Setup check skipped, database unavailable (%s)", type(exc).__name__)
            return False
        if skip:
            remove_token_file(data_dir)  # a stale token must not outlive the need for it
            return False
        self.token = secrets.token_urlsafe(32)
        path = token_path(data_dir)
        written = False
        if path:
            try:
                write_token_file(path, self.token)
                written = True
            except OSError as exc:
                log.warning("Could not write the setup token file (%s)", type(exc).__name__)
        if written:
            log.warning("Setup required: open /setup and enter the token from %s (also printed here once: %s)", path, self.token)
        else:
            log.warning("Setup required: open /setup and enter the token printed here once (no usable data directory for a token file): %s", self.token)
        self.active = True
        return True

    def is_active(self, sessions) -> bool:
        if not self.active:
            return False
        if admin_exists(sessions):
            self.close()
            return False
        return True

    def close(self):
        self.active, self.token = False, None
        remove_token_file(self.data_dir)


def _form(body: bytes) -> dict:
    return {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}


def install(app, *, state: SetupState, sessions, sessions_store, live, api_open, audit_actor="setup"):
    """Register /setup and the gate. Call after ``webui.mount`` so the gate runs before the web gate."""
    env = build_env()

    def page(request, status=200, *, error=None, username="admin", csrf=None):
        csrf = csrf or secrets.token_urlsafe(32)
        body = env.get_template("setup.html").render(info=None, nav=[], path="/setup", state_class={}, error=error,
                                                     username=username, csrf=csrf)
        response = HTMLResponse(body, status_code=status, headers=SECURITY_HEADERS)
        response.set_cookie(CSRF_COOKIE, csrf, httponly=True, samesite="strict", path="/setup",
                            secure=live.web_cookie_secure)
        return response

    def not_found():
        return JSONResponse(status_code=404, content={"error": "not_found", "detail": {"error": "not_found"}})

    @app.middleware("http")
    async def setup_gate(request: Request, call_next):
        path = request.url.path
        if not await run_in_threadpool(state.is_active, sessions):
            return not_found() if path == "/setup" else await call_next(request)
        if path in ("/setup", "/livez", "/healthz", "/readyz") or path.startswith("/static/"):
            return await call_next(request)
        if path in ("/", "/login", "/ui") or path.startswith("/ui/"):
            return RedirectResponse("/setup", status_code=303, headers=SECURITY_HEADERS)
        if not path.startswith("/auth/") and api_open():
            return await call_next(request)  # an API token (or the explicit no-auth mode) is already configured
        return JSONResponse(status_code=503, content={"error": "setup_required"})

    @app.get("/setup", include_in_schema=False)
    def setup_page(request: Request):
        return page(request)

    @app.post("/setup", include_in_schema=False)
    async def setup_submit(request: Request):
        ip = request.client.host if request.client else ""
        form = _form(await request.body())
        for throttle, key in ((state.throttle, ip), (state.global_throttle, GLOBAL_KEY)):
            try:
                throttle.check("setup", key)
            except webauth.WebAuthError:
                response = page(request, 429, error=t("setup.throttled"))
                response.headers["Retry-After"] = str(state.throttle.lockout)
                return response
        cookie = request.cookies.get(CSRF_COOKIE)
        if not cookie or not hmac.compare_digest(cookie, form.get("_csrf", "")):
            return page(request, 403, error=t("setup.denied"))
        expected = state.token
        presented = form.get("token", "")
        if not expected or not hmac.compare_digest(presented.encode(), expected.encode()):
            state.throttle.record_failure("setup", ip)
            state.global_throttle.record_failure("setup", GLOBAL_KEY)
            return page(request, 403, error=t("setup.denied"))
        username = form.get("username", "").strip() or "admin"
        password, confirm = form.get("password", ""), form.get("confirm", "")
        try:
            webauth._username(username)
            webauth.validate_password(password)
        except webauth.WebAuthError as exc:
            msg = t("setup.error_weak") if exc.code == "weak_password" else t("setup.error_username")
            return page(request, 422, error=msg, username=username)
        if password != confirm:
            return page(request, 422, error=t("setup.error_mismatch"), username=username)

        def create():
            with state.lock, sessions() as session:
                try:
                    if session.get_bind().dialect.name == "sqlite":
                        session.connection().exec_driver_sql("BEGIN IMMEDIATE")  # write lock before the re-check
                    if has_admin(session):
                        session.rollback()
                        return None
                    account = webauth.create_account(session, username, password, "admin", actor=audit_actor)
                    session.commit()
                    return account.id
                except webauth.WebAuthError as exc:
                    session.rollback()
                    return exc.code
                except BaseException:
                    session.rollback()
                    raise

        result = await run_in_threadpool(create)
        if result is None:
            return not_found()
        if isinstance(result, str):
            return page(request, 409, error=t("setup.error_username"), username=username)
        state.close()
        state.throttle.record_success("setup", ip)
        token, _csrf = sessions_store.create(result, ip)
        response = RedirectResponse("/ui/", status_code=303, headers=SECURITY_HEADERS)
        response.set_cookie("wgoctopus_session", token, httponly=True, samesite="lax", path="/",
                            secure=live.web_cookie_secure, max_age=live.web_session_ttl)
        response.delete_cookie(CSRF_COOKIE, path="/setup")
        log.warning("Setup complete: first admin created, setup closed")
        return response
