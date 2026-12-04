import logging
import re
from datetime import UTC, datetime, timedelta

import pytest
from api_helpers import RecordingReconciler
from fastapi.testclient import TestClient
from sqlalchemy import select

from wgoctopus_orch import api_tokens, webauth
from wgoctopus_orch.api import create_app
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import ApiToken, Event, Setting

PW = "long-enough-password"
CLEAR = ("WGOCTOPUS_API_TOKEN", "WGOCTOPUS_API_TOKEN_FILE", "WGOCTOPUS_API_ALLOW_NO_AUTH")


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def build(tmp_path, crypto, monkeypatch, env_token=None, allow_no_auth=False, name="t.db"):
    for key in CLEAR:
        monkeypatch.delenv(key, raising=False)
    if env_token:
        monkeypatch.setenv("WGOCTOPUS_API_TOKEN", env_token)
    if allow_no_auth:
        monkeypatch.setenv("WGOCTOPUS_API_ALLOW_NO_AUTH", "true")
    monkeypatch.setenv("WGOCTOPUS_WEB_COOKIE_SECURE", "false")
    monkeypatch.setenv("WGOCTOPUS_AGENT_IMAGE_STORE_DIR", str(tmp_path / "images"))
    monkeypatch.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", "env-admin-password-1")
    url = f"sqlite:///{tmp_path / name}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    with sessions.begin() as s:
        webauth.create_account(s, "ops", PW, "operator")
        webauth.create_account(s, "view", PW, "viewer")
        webauth.create_account(s, "boss", PW, "admin")
    app = create_app(session_factory=sessions, reconciler=RecordingReconciler(), crypto=crypto, migrate=False)
    return app, sessions, engine


@pytest.fixture
def env_app(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch, env_token="env-tok")
    with TestClient(app) as client:
        yield client, sessions, app
    engine.dispose()


@pytest.fixture
def bare_app(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with TestClient(app) as client:
        yield client, sessions, app
    engine.dispose()


def login(client, user="boss"):
    r = client.post("/auth/login", json={"username": user, "password": PW})
    assert r.status_code == 200
    return r.json()["csrf_token"]


# ---- lookup -------------------------------------------------------------------------------------

def test_lookup_ok_unknown_revoked_expired(bare_app):
    client, sessions, _app = bare_app
    good = api_tokens.mint_api_token(sessions, "good")
    revoked = api_tokens.mint_api_token(sessions, "revoked")
    expired = api_tokens.mint_api_token(sessions, "expired")
    with sessions.begin() as s:
        s.scalar(select(ApiToken).where(ApiToken.name == "revoked")).revoked_at = datetime.now(UTC)
        s.scalar(select(ApiToken).where(ApiToken.name == "expired")).expires_at = datetime.now(UTC) - timedelta(seconds=1)
    assert api_tokens.authenticate(good, None, sessions) == "good"
    assert api_tokens.authenticate("wgo_unknown", None, sessions) is None
    assert api_tokens.authenticate(revoked, None, sessions) is None
    assert api_tokens.authenticate(expired, None, sessions) is None
    assert client.get("/v1/instances", headers=bearer(good)).status_code == 200
    assert client.get("/v1/instances", headers=bearer(expired)).status_code == 401


def test_has_tokens_counts_only_active(bare_app):
    _client, sessions, _app = bare_app
    assert api_tokens.has_tokens(None, sessions) is False
    api_tokens.mint_api_token(sessions, "a")
    assert api_tokens.has_tokens(None, sessions) is True
    with sessions.begin() as s:
        s.scalar(select(ApiToken)).revoked_at = datetime.now(UTC)
    assert api_tokens.has_tokens(None, sessions) is False
    assert api_tokens.has_tokens("env", sessions) is True


def test_last_used_is_throttled_to_60s(bare_app, monkeypatch):
    _client, sessions, _app = bare_app
    token = api_tokens.mint_api_token(sessions, "t")
    clock = [datetime(2030, 1, 1, tzinfo=UTC)]
    monkeypatch.setattr(api_tokens, "now_utc", lambda: clock[0])

    def last():
        with sessions() as s:
            return s.scalar(select(ApiToken)).last_used_at

    assert last() is None
    api_tokens.authenticate(token, None, sessions)
    first = last()
    assert first is not None
    clock[0] += timedelta(seconds=30)
    api_tokens.authenticate(token, None, sessions)
    assert last() == first
    clock[0] += timedelta(seconds=31)
    api_tokens.authenticate(token, None, sessions)
    assert last() != first


def test_last_used_write_error_never_blocks_auth(bare_app, monkeypatch):
    _client, sessions, _app = bare_app
    token = api_tokens.mint_api_token(sessions, "t")
    monkeypatch.setattr(api_tokens, "update", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    assert api_tokens.authenticate(token, None, sessions) == "t"


def test_minted_token_authenticates_like_env_token_for_the_bot(env_app):
    client, sessions, _app = env_app
    minted = api_tokens.mint_api_token(sessions, "bot")
    for path in ("/v1/instances", "/v1/nodes", "/v1/events"):
        assert client.get(path, headers=bearer(minted)).status_code == client.get(path, headers=bearer("env-tok")).status_code == 200


# ---- migration of the legacy setting -----------------------------------------------------------

def _old_mint(sessions, crypto, token):
    with sessions.begin() as s:
        s.merge(Setting(key="api_token_hash", value={"enc": crypto.encrypt(api_tokens.hash_token(token))},
                        encrypted=True, source="db", updated_by="cli"))


def test_legacy_hash_is_adopted_at_startup_before_serving(tmp_path, crypto, monkeypatch):
    for key in CLEAR:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("WGOCTOPUS_AGENT_IMAGE_STORE_DIR", str(tmp_path / "images"))
    monkeypatch.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", "env-admin-password-1")
    url = f"sqlite:///{tmp_path / 'old.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    # the old state: a secret setting holding the hash of the previously minted plaintext
    with sessions.begin() as s:
        s.add(Setting(key="api_token_hash", value={"enc": crypto.encrypt(api_tokens.hash_token("old-plaintext"))},
                encrypted=True, source="db", updated_by="cli"))
    app = create_app(session_factory=sessions, reconciler=RecordingReconciler(), crypto=crypto, migrate=False)
    with TestClient(app) as client:
        assert client.get("/v1/instances", headers=bearer("old-plaintext")).status_code == 200
        with sessions() as s:
            assert s.get(Setting, "api_token_hash") is None
            row = s.scalar(select(ApiToken))
            assert (row.name, row.created_by, row.prefix) == ("migrated", "migration", "????")
        listed = client.get("/v1/api-tokens", headers=bearer("old-plaintext")).json()
        assert [t["name"] for t in listed] == ["migrated"]
    engine.dispose()


def test_adopt_legacy_hash_is_idempotent_and_keeps_undecryptable(tmp_path, crypto, monkeypatch):
    _app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    assert api_tokens.adopt_legacy_hash(sessions, crypto) is False
    _old_mint(sessions, crypto, "p1")
    assert api_tokens.adopt_legacy_hash(sessions, crypto) is True
    assert api_tokens.adopt_legacy_hash(sessions, crypto) is False
    assert api_tokens.authenticate("p1", None, sessions) == "migrated"
    from cryptography.fernet import Fernet

    from wgoctopus_orch.crypto import Crypto
    _old_mint(sessions, crypto, "p2")
    assert api_tokens.adopt_legacy_hash(sessions, Crypto(Fernet.generate_key())) is False
    with sessions() as s:
        assert s.get(Setting, "api_token_hash") is not None
    engine.dispose()


# ---- account_admin bug fix ---------------------------------------------------------------------

def test_web_accounts_accepts_stored_token(env_app):
    client, sessions, _app = env_app
    stored = api_tokens.mint_api_token(sessions, "adm")
    assert client.get("/v1/web-accounts", headers=bearer(stored)).status_code == 200
    assert client.get("/v1/web-accounts", headers=bearer("env-tok")).status_code == 200
    assert client.get("/v1/web-accounts", headers=bearer("wgo_nope")).status_code == 401


# ---- REST ----------------------------------------------------------------------------------------

def test_rest_requires_admin(env_app):
    client, _sessions, _app = env_app
    assert client.get("/v1/api-tokens").status_code == 401
    assert client.get("/v1/api-tokens", headers=bearer("bad")).status_code == 401
    login(client, "ops")
    assert client.get("/v1/api-tokens").status_code == 403
    client.cookies.clear()
    login(client, "view")
    assert client.get("/v1/api-tokens").status_code == 403
    client.cookies.clear()
    login(client, "boss")
    assert client.get("/v1/api-tokens").status_code == 200


def test_rest_web_admin_needs_csrf_for_writes(env_app):
    client, _sessions, _app = env_app
    csrf = login(client)
    assert client.post("/v1/api-tokens", json={"name": "x"}).status_code == 403
    r = client.post("/v1/api-tokens", json={"name": "x"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 201


def test_rest_create_list_revoke_and_plaintext_shown_once(env_app, caplog):
    client, sessions, _app = env_app
    caplog.set_level(logging.DEBUG)
    r = client.post("/v1/api-tokens", headers=bearer("env-tok"), json={"name": "bot", "expires_in_days": 30})
    assert r.status_code == 201
    body = r.json()
    token = body["token"]
    assert token.startswith("wgo_") and body["prefix"] == token[4:8] and body["created_by"] == "env"
    assert body["status"] == "active" and body["expires_at"] is not None
    digest = api_tokens.hash_token(token)
    listing = client.get("/v1/api-tokens", headers=bearer(token))
    assert token not in listing.text and digest not in listing.text and "token_hash" not in listing.text
    data = listing.json()
    assert data[0] == {**data[0], "name": "env", "source": "env", "locked": True, "revocable": False}
    assert [t["name"] for t in data] == ["env", "bot"]
    assert client.get("/v1/instances", headers=bearer(token)).status_code == 200
    rv = client.delete(f"/v1/api-tokens/{body['id']}", headers=bearer("env-tok"))
    assert rv.status_code == 200 and rv.json()["status"] == "revoked"
    assert client.delete(f"/v1/api-tokens/{body['id']}", headers=bearer("env-tok")).status_code == 200  # idempotent
    assert client.get("/v1/instances", headers=bearer(token)).status_code == 401
    assert client.delete("/v1/api-tokens/9999", headers=bearer("env-tok")).status_code == 404
    # leaks: events, logs, later responses
    with sessions() as s:
        events = [(e.kind, e.subject, e.data) for e in s.scalars(select(Event)) if e.kind.startswith("api_token.")]
    assert [e[0] for e in events] == ["api_token.created", "api_token.revoked"]
    assert all(set(e[2]) == {"id", "name", "by"} and e[2]["by"] == "env" for e in events)
    assert token not in repr(events) and digest not in repr(events)
    assert token not in caplog.text and digest not in caplog.text


def test_rest_validation_duplicate_and_cap(env_app):
    client, _sessions, _app = env_app
    h = bearer("env-tok")
    assert client.post("/v1/api-tokens", headers=h, json={"name": "a"}).status_code == 201
    assert client.post("/v1/api-tokens", headers=h, json={"name": "a"}).status_code == 409
    assert client.post("/v1/api-tokens", headers=h, json={"name": "env"}).status_code == 409
    for bad in ({}, {"name": ""}, {"name": "x" * 65}, {"name": "b", "expires_in_days": 0},
                {"name": "b", "expires_in_days": "3"}, {"name": "b", "expires_in_days": True}):
        assert client.post("/v1/api-tokens", headers=h, json=bad).status_code == 422, bad
    for i in range(api_tokens.MAX_ACTIVE - 1):
        assert client.post("/v1/api-tokens", headers=h, json={"name": f"n{i}"}).status_code == 201
    over = client.post("/v1/api-tokens", headers=h, json={"name": "over"})
    assert over.status_code == 409 and over.json()["detail"]["error"] == "too_many_tokens"


def test_last_token_lockout_guard(bare_app):
    client, sessions, _app = bare_app
    first = api_tokens.mint_api_token(sessions, "first")
    ids = {}
    with sessions() as s:
        ids["first"] = s.scalar(select(ApiToken.id))
    r = client.delete(f"/v1/api-tokens/{ids['first']}", headers=bearer(first))
    assert r.status_code == 409 and r.json()["detail"]["error"] == "last_token"
    second = client.post("/v1/api-tokens", headers=bearer(first), json={"name": "second"}).json()
    # self-revoke is fine while another active token remains
    assert client.delete(f"/v1/api-tokens/{ids['first']}", headers=bearer(first)).status_code == 200
    assert client.delete(f"/v1/api-tokens/{second['id']}", headers=bearer(second["token"])).status_code == 409


def test_last_token_guard_exceptions_env_and_no_auth(tmp_path, crypto, monkeypatch):
    for kwargs in ({"env_token": "env-tok"}, {"allow_no_auth": True}):
        app, sessions, engine = build(tmp_path, crypto, monkeypatch, name=f"x{len(kwargs)}{next(iter(kwargs))}.db", **kwargs)
        api_tokens.mint_api_token(sessions, "only")
        with TestClient(app) as client:
            csrf = login(client)
            listing = client.get("/v1/api-tokens").json()
            only = next(t for t in listing if t["name"] == "only")
            assert client.delete(f"/v1/api-tokens/{only['id']}", headers={"X-CSRF-Token": csrf}).status_code == 200
        engine.dispose()


def test_revoke_audit_actor_is_web_username_or_token_name(env_app):
    client, sessions, _app = env_app
    csrf = login(client)
    created = client.post("/v1/api-tokens", json={"name": "w"}, headers={"X-CSRF-Token": csrf}).json()
    token = created["token"]
    other = client.post("/v1/api-tokens", json={"name": "o"}, headers={"X-CSRF-Token": csrf}).json()
    client.delete(f"/v1/api-tokens/{other['id']}", headers=bearer(token))
    with sessions() as s:
        events = {(e.kind, e.data["name"]): e.data["by"] for e in s.scalars(select(Event)) if e.kind.startswith("api_token.")}
    assert events[("api_token.created", "w")] == "boss"
    assert events[("api_token.revoked", "o")] == "w"


# ---- UI ------------------------------------------------------------------------------------------

def _form_csrf(client):
    html = client.get("/ui/api-tokens").text
    return re.search(r'name="_csrf" value="([^"]+)"', html).group(1)


def test_ui_is_admin_only(env_app):
    client, _sessions, _app = env_app
    assert client.get("/ui/api-tokens", follow_redirects=False).status_code == 303
    login(client, "view")
    assert client.get("/ui/api-tokens").status_code == 403
    client.cookies.clear()
    login(client, "ops")
    assert client.get("/ui/api-tokens").status_code == 403
    assert client.post("/ui/api-tokens", data={"name": "x"}).status_code == 403
    client.cookies.clear()
    login(client, "boss")
    r = client.get("/ui/api-tokens")
    assert r.status_code == 200 and "/ui/api-tokens" in r.text and "environment (locked)" in r.text


def test_ui_create_reveal_once_revoke_and_csrf(env_app, caplog):
    client, sessions, _app = env_app
    caplog.set_level(logging.DEBUG)
    login(client)
    csrf = _form_csrf(client)
    assert client.post("/ui/api-tokens", data={"name": "ui"}).status_code == 403
    assert client.post("/ui/api-tokens", data={"name": "ui", "_csrf": "wrong"}).status_code == 403
    r = client.post("/ui/api-tokens", data={"name": "ui", "expires_in_days": "7", "_csrf": csrf}, follow_redirects=False)
    assert r.status_code == 200 and "no-store" in r.headers["cache-control"]
    token = re.search(r'id="new-api-token">([^<]+)<', r.text).group(1)
    assert token.startswith("wgo_") and api_tokens.authenticate(token, None, sessions) == "ui"
    again = client.get("/ui/api-tokens")
    assert token not in again.text and "ui" in again.text and "no-store" in again.headers["cache-control"]
    assert token not in client.get("/ui/").text
    assert str(r.url).endswith("/ui/api-tokens") and "token=" not in str(r.url)
    # duplicate and bad input
    assert client.post("/ui/api-tokens", data={"name": "ui", "_csrf": csrf}).status_code == 409
    assert client.post("/ui/api-tokens", data={"name": "z", "expires_in_days": "abc", "_csrf": csrf}).status_code == 422
    with sessions() as s:
        tid = s.scalar(select(ApiToken.id).where(ApiToken.name == "ui"))
    assert client.post(f"/ui/api-tokens/{tid}/revoke", data={}).status_code == 403
    rv = client.post(f"/ui/api-tokens/{tid}/revoke", data={"_csrf": csrf}, follow_redirects=False)
    assert rv.status_code == 303 and rv.headers["location"] == "/ui/api-tokens"
    assert api_tokens.authenticate(token, None, sessions) is None
    assert client.post("/ui/api-tokens/9999/revoke", data={"_csrf": csrf}).status_code == 404
    assert token not in caplog.text
    with sessions() as s:
        assert token not in repr([e.data for e in s.scalars(select(Event))])


def test_ui_last_token_revoke_is_refused(bare_app):
    client, sessions, _app = bare_app
    api_tokens.mint_api_token(sessions, "solo")
    login(client)
    csrf = _form_csrf(client)
    with sessions() as s:
        tid = s.scalar(select(ApiToken.id))
    r = client.post(f"/ui/api-tokens/{tid}/revoke", data={"_csrf": csrf})
    assert r.status_code == 409 and "last active API token" in r.text
    with sessions() as s:
        assert s.get(ApiToken, tid).revoked_at is None


def test_bootstrap_has_no_token_keys():
    from wgoctopus_orch.settings_registry import REGISTRY
    assert "api_token_hash" not in REGISTRY
