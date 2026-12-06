import pytest
from api_helpers import RecordingReconciler
from fastapi.testclient import TestClient
from sqlalchemy import select

from wgoctopus_orch import webauth
from wgoctopus_orch.api import create_app
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import WebAccount

ENV_PW = "env-password-123456"
UI_PW = "ui-changed-password-1"


@pytest.fixture
def env(tmp_path, crypto, monkeypatch):
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "test-admin-token")
    monkeypatch.setenv("WGOCTOPUS_WEB_COOKIE_SECURE", "false")
    url = f"sqlite:///{tmp_path / 'pw.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)

    def start():
        return TestClient(create_app(session_factory=sessions, reconciler=RecordingReconciler(), crypto=crypto, migrate=False))

    def row():
        with sessions() as s:
            a = s.scalar(select(WebAccount).where(WebAccount.username == "admin"))
            return a and (a.password_hash, a.web_enabled, a.role)

    yield start, sessions, row, monkeypatch
    engine.dispose()


def login(client, password, user="admin"):
    return client.post("/auth/login", json={"username": user, "password": password}).status_code


def test_ui_change_survives_restart_when_env_unset(env):
    start, sessions, _row, mp = env
    mp.delenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", raising=False)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", ENV_PW, "admin")
        webauth.set_password(s, s.scalar(select(WebAccount)), UI_PW)
    with start() as client:
        assert login(client, UI_PW) == 200
    with start() as client:
        assert login(client, UI_PW) == 200


def test_env_password_applied_once_when_account_missing(env):
    start, _sessions, row, mp = env
    mp.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", ENV_PW)
    with start() as client:
        assert login(client, ENV_PW) == 200
    first = row()
    with start() as client:
        assert login(client, ENV_PW) == 200
    assert row() == first


def test_matching_hash_never_rewritten(env):
    start, _sessions, row, mp = env
    mp.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", ENV_PW)
    with start():
        pass
    before = row()
    for _ in range(2):
        with start():
            pass
    assert row() == before  # same salt, same hash


def test_env_rotation_reapplied_with_warning(env, caplog):
    start, _sessions, row, mp = env
    mp.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", ENV_PW)
    with start():
        pass
    before = row()
    mp.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", "rotated-env-password-9")
    caplog.set_level("WARNING")
    with start() as client:
        assert login(client, "rotated-env-password-9") == 200
        assert login(client, ENV_PW) == 401
    assert row()[0] != before[0]
    assert "admin password re-applied from env" in caplog.text
    assert "rotated-env-password-9" not in caplog.text


def test_stale_hash_is_reapplied_from_env(env, caplog):
    """The documented claim: an env password overwrites a UI-changed password at restart.

    Target semantics: env password set means the admin password is env-managed, so a hash that no
    longer matches is re-applied at start (the UI is refused while it is set, so this only happens
    for a change made before the lock or directly in the database).
    """
    start, sessions, _row, mp = env
    mp.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", ENV_PW)
    with start():
        pass
    with sessions.begin() as s:
        webauth.set_password(s, s.scalar(select(WebAccount)), UI_PW)
    caplog.set_level("WARNING")
    with start() as client:
        assert login(client, ENV_PW) == 200
        assert login(client, UI_PW) == 401
    assert "admin password re-applied from env" in caplog.text


def test_reenables_and_forces_admin_role(env):
    start, sessions, row, mp = env
    mp.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", ENV_PW)
    with start():
        pass
    with sessions.begin() as s:
        a = s.scalar(select(WebAccount))
        a.web_enabled, a.role = False, "viewer"
    with start() as client:
        assert login(client, ENV_PW) == 200
    assert row()[1:] == (True, "admin")


def test_patch_and_ui_refused_while_env_set(env):
    start, sessions, row, mp = env
    mp.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", ENV_PW)
    bearer = {"Authorization": "Bearer test-admin-token"}
    with sessions.begin() as s:
        webauth.create_account(s, "ops", ENV_PW, "operator")
    with start() as client:
        before = row()
        r = client.patch("/v1/web-accounts/admin", headers=bearer, json={"password": "another-password-12"})
        assert r.status_code == 409 and r.json()["detail"] == {"error": "password_locked_by_env"}
        assert row() == before
        # other accounts and other fields are unaffected
        assert client.patch("/v1/web-accounts/ops", headers=bearer, json={"password": "another-password-12"}).status_code == 200
        assert client.patch("/v1/web-accounts/admin", headers=bearer, json={"role": "admin"}).status_code == 200
        # UI route
        assert login(client, ENV_PW) == 200
        me = client.get("/auth/me").json()
        with sessions() as s:
            admin_id = s.scalar(select(WebAccount.id).where(WebAccount.username == "admin"))
        r = client.post(f"/ui/accounts/{admin_id}/password", data={"password": "another-password-12"},
                        headers={"X-CSRF-Token": me["csrf_token"]}, follow_redirects=False)
        assert r.status_code == 409
        assert row() == before


def test_patch_allowed_when_env_unset(env):
    start, sessions, _row, mp = env
    mp.delenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", raising=False)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", ENV_PW, "admin")
    with start() as client:
        r = client.patch("/v1/web-accounts/admin", headers={"Authorization": "Bearer test-admin-token"},
                         json={"password": UI_PW})
        assert r.status_code == 200
        assert login(client, UI_PW) == 200
