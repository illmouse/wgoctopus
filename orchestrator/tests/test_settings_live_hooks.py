"""Live application of database settings: change hooks, web gate, sessions, OIDC and the probe tracker."""

from types import SimpleNamespace

import httpx
import pytest
from api_helpers import RecordingReconciler
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from test_oidc import CLIENT_ID, ISSUER, REDIRECT, ROLE_MAP, SECRET, FakeIdp, sign_in

from wgoctopus_orch import webauth
from wgoctopus_orch.api import create_app
from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import WebSession
from wgoctopus_orch.probe_status import ProbeState
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.settings_live import LiveSettings
from wgoctopus_orch.settings_store import Locked, NotEditable

PW = "long-enough-password"


@pytest.fixture
def db(tmp_path):
    url = f"sqlite:///{tmp_path / 'hooks.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    yield make_session_factory(engine)
    engine.dispose()


@pytest.fixture
def crypto():
    return Crypto(Fernet.generate_key())


# ---- stage 1: LiveSettings.on_change -----------------------------------------------------------

def recorder(settings):
    calls = []
    settings.on_change(calls.append)
    return calls


def test_on_change_reports_changed_keys(db, crypto):
    settings = LiveSettings({})
    settings.attach_db(db, crypto)
    calls = recorder(settings)
    settings.write("health_interval", 5, "t")
    assert calls == [frozenset({"health_interval"})]
    settings.write("health_interval", 5, "t")  # same value again: nothing changed
    assert len(calls) == 1
    settings.delete("health_interval", "t")
    assert calls[-1] == frozenset({"health_interval"})
    assert settings.delete("health_interval", "t") is False and len(calls) == 2


def test_on_change_includes_derived_keys(db, crypto):
    settings = LiveSettings({})
    settings.attach_db(db, crypto)
    calls = recorder(settings)
    settings.write("web_cookie_secure", "false", "t")
    assert calls == [frozenset({"web_cookie_secure"})]


def test_locked_write_triggers_nothing(db, crypto):
    settings = LiveSettings({"WGOCTOPUS_HEALTH_INTERVAL": "9"})
    settings.attach_db(db, crypto)
    calls = recorder(settings)
    with pytest.raises(Locked):
        settings.write("health_interval", 5, "t")
    with pytest.raises(NotEditable):
        settings.write("database_url", "sqlite://", "t")
    with pytest.raises(NotEditable):
        settings.write("api_docs", True, "t")
    assert calls == []


def test_hook_exception_is_swallowed_and_others_still_run(db, crypto, caplog):
    settings = LiveSettings({})
    settings.attach_db(db, crypto)

    def broken(_changed):
        raise RuntimeError("boom")
    settings.on_change(broken)
    calls = recorder(settings)
    settings.write("health_interval", 4, "t")
    assert settings.health_interval == 4 and len(calls) == 1
    assert "Settings change hook failed" in caplog.text


def test_hook_runs_outside_the_lock_and_may_write(db, crypto):
    settings = LiveSettings({})
    settings.attach_db(db, crypto)
    seen = []

    def hook(changed):
        if "health_interval" in changed:
            settings.write("reconcile_interval", 7, "hook")  # would deadlock/recurse badly inside the lock
        seen.append(changed)
    settings.on_change(hook)
    settings.write("health_interval", 4, "t")
    assert settings.reconcile_interval == 7 and len(seen) == 2


def test_attach_notifies_only_when_values_change(db, crypto):
    seeded = LiveSettings({})
    seeded.attach_db(db, crypto)
    seeded.write("health_interval", 4, "t")

    empty_db = LiveSettings({})
    calls = recorder(empty_db)
    empty_db.attach_db(db, crypto)
    assert calls == [frozenset({"health_interval"})]

    same = LiveSettings({"WGOCTOPUS_HEALTH_INTERVAL": "4"})
    calls = recorder(same)
    same.attach_db(db, crypto)
    assert calls == []  # env wins, nothing visible changed

    nothing = LiveSettings({})
    calls = recorder(nothing)
    nothing.reload()
    assert calls == []


def test_reload_notifies_on_changed_rows(db, crypto):
    settings = LiveSettings({})
    settings.attach_db(db, crypto)
    other = LiveSettings({})
    other.attach_db(db, crypto)
    other.write("health_interval", 3, "t")
    calls = recorder(settings)
    settings.reload()
    assert calls == [frozenset({"health_interval"})] and settings.health_interval == 3


# ---- stage 2: web gate, sessions, OIDC ---------------------------------------------------------

def make_app(db, crypto, monkeypatch, **kwargs):
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "test-admin-token")
    monkeypatch.setenv("WGOCTOPUS_WEB_COOKIE_SECURE", "false")
    with db.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
    return create_app(session_factory=db, reconciler=RecordingReconciler(), crypto=crypto, migrate=False, **kwargs)


def login(client):
    return client.post("/auth/login", json={"username": "admin", "password": PW})


def session_count(db):
    with db() as s:
        return s.scalar(select(func.count()).select_from(WebSession))


def test_db_web_disabled_gates_at_startup_and_toggles_live(db, crypto, monkeypatch):
    seed = LiveSettings({})
    seed.attach_db(db, crypto)
    seed.write("web_enabled", False, "t")
    app = make_app(db, crypto, monkeypatch)
    with TestClient(app, follow_redirects=False) as client:
        assert login(client).status_code == 404
        assert client.get("/auth/me").status_code == 404
        for path in ("/", "/login", "/ui/", "/static/app.js"):
            assert client.get(path).status_code == 404
        assert client.get("/v1/instances", headers={"Authorization": "Bearer test-admin-token"}).status_code == 200
        assert client.get("/auth/me").json() == {"error": "not_found", "detail": {"error": "not_found"}}

        app.state.settings.write("web_enabled", True, "t")
        assert login(client).status_code == 200
        assert client.get("/ui/").status_code == 200
        assert client.get("/login").status_code in (200, 303)
        assert session_count(db) == 1


def test_disabling_web_revokes_all_sessions_and_reenable_does_not_resurrect(db, crypto, monkeypatch, caplog):
    app = make_app(db, crypto, monkeypatch)
    with db.begin() as s:
        webauth.create_account(s, "viewer", PW, "viewer")
    with TestClient(app, follow_redirects=False) as client:
        assert login(client).status_code == 200
        other = TestClient(app, follow_redirects=False)
        assert other.post("/auth/login", json={"username": "viewer", "password": PW}).status_code == 200
        assert client.get("/auth/me").status_code == 200 and session_count(db) == 2

        app.state.settings.write("web_enabled", False, "t")
        assert session_count(db) == 0
        assert "revoked 2 web session" in caplog.text
        assert client.get("/auth/me").status_code == 404 and client.get("/ui/").status_code == 404

        app.state.settings.write("web_enabled", True, "t")
        assert client.get("/auth/me").status_code == 401
        assert other.get("/auth/me").status_code == 401
        assert client.get("/ui/").status_code == 303
        assert login(client).status_code == 200  # a fresh login works again


def test_enabling_web_does_not_revoke_sessions(db, crypto, monkeypatch):
    app = make_app(db, crypto, monkeypatch)
    with TestClient(app) as client:
        assert login(client).status_code == 200
        app.state.settings.write("web_session_ttl", 600, "t")
        app.state.settings.write("web_enabled", True, "t")
        assert client.get("/auth/me").status_code == 200


def test_session_ttl_and_idle_apply_to_new_sessions_only(db, crypto, monkeypatch):
    app = make_app(db, crypto, monkeypatch)
    with TestClient(app) as first, TestClient(app) as second:
        assert login(first).status_code == 200
        app.state.settings.write("web_session_ttl", 60, "t")
        assert "max-age=60" in login(second).headers["set-cookie"].lower()
        with db() as s:
            rows = s.scalars(select(WebSession).order_by(WebSession.created_at)).all()
            lifetimes = [round((r.expires_at - r.created_at).total_seconds()) for r in rows]
        assert lifetimes[0] == 28800 and lifetimes[1] == 60  # the existing session keeps its stored expiry
        assert first.get("/auth/me").status_code == 200

        store = app.state.web_sessions
        assert store.ttl_seconds == 60 and store.idle_seconds == 3600
        app.state.settings.write("web_session_idle", 1, "t")
        assert store.idle_seconds == 1


def test_session_store_accepts_ints_and_callables(db):
    fixed = webauth.SessionStore(db, ttl_seconds=5, idle_seconds=6)
    assert (fixed.ttl_seconds, fixed.idle_seconds) == (5, 6)
    box = {"ttl": 1}
    live = webauth.SessionStore(db, ttl_seconds=lambda: box["ttl"], idle_seconds=lambda: 2)
    box["ttl"] = 9
    assert (live.ttl_seconds, live.idle_seconds) == (9, 2)


def test_oidc_appears_and_changes_after_db_writes(db, crypto, monkeypatch):
    idp = FakeIdp()
    app = make_app(db, crypto, monkeypatch, oidc_transport=httpx.MockTransport(idp.handler))
    with TestClient(app, follow_redirects=False) as client:
        settings = app.state.settings
        assert app.state.oidc_get() is None
        assert client.get("/auth/methods").json() == {"local": True, "oidc": False}
        assert client.get("/auth/oidc/login").status_code == 404

        for key, value in (("oidc_issuer", ISSUER), ("oidc_client_id", CLIENT_ID), ("oidc_client_secret", SECRET),
                           ("oidc_redirect_url", REDIRECT), ("oidc_role_map", ROLE_MAP)):
            settings.write(key, value, "t")
        provider = app.state.oidc_get()
        assert provider is not None and app.state.oidc_get() is provider  # cached while unchanged
        assert client.get("/auth/methods").json() == {"local": True, "oidc": True}
        assert sign_in(client, idp).status_code == 303
        assert client.get("/auth/me").json()["source"] == "oidc"

        settings.write("oidc_scopes", "openid profile", "t")
        rebuilt = app.state.oidc_get()
        assert rebuilt is not provider and rebuilt.scopes == "openid profile"

        settings.delete("oidc_role_map", "t")  # incomplete configuration disables OIDC again
        assert app.state.oidc_get() is None
        assert client.get("/auth/oidc/login").status_code == 404


# ---- stage 3: probe tracker --------------------------------------------------------------------

def test_probe_tracker_honors_db_values_after_startup(db, crypto):
    settings = LiveSettings({})
    settings.attach_db(db, crypto)
    reconciler = Reconciler(db, lambda _node: None, settings)
    tracker = reconciler._probe_tracker
    assert (tracker.stale_seconds, tracker.grace_seconds) == (180, 60)
    settings.write("probe_stale_seconds", 10, "t")
    settings.write("probe_grace_seconds", 5, "t")
    assert (tracker.stale_seconds, tracker.grace_seconds) == (10, 5)
    scrape = SimpleNamespace(ok=True, interfaces={"wg": {}}, peers={("wg", "k"): SimpleNamespace(handshake_ts=100)})
    assert tracker.evaluate(1, scrape, True, "wg", "k", 105)[0] == ProbeState.UP
    assert tracker.evaluate(1, scrape, True, "wg", "k", 120)[0] == ProbeState.DOWN  # age 20 > the stored 10
