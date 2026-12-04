import logging
from unittest import mock

import pytest
from api_helpers import RecordingReconciler
from fastapi.testclient import TestClient
from sqlalchemy import select

from wgoctopus_orch import api_tokens
from wgoctopus_orch.api import create_app
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import Event, Setting, SettingHistory

ENV_VARS = ("WGOCTOPUS_API_TOKEN", "WGOCTOPUS_API_TOKEN_FILE", "WGOCTOPUS_API_ALLOW_NO_AUTH")


@pytest.fixture
def zero(tmp_path, crypto, monkeypatch):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WGOCTOPUS_AGENT_IMAGE_STORE_DIR", str(tmp_path / "images"))
    monkeypatch.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", "env-admin-password-1")  # not a first-run setup scenario
    url = f"sqlite:///{tmp_path / 'tok.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    app = create_app(session_factory=sessions, reconciler=RecordingReconciler(), crypto=crypto, migrate=False)
    with TestClient(app) as client:
        yield client, app, sessions, monkeypatch
    engine.dispose()


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_empty_environment_constructs_and_denies(zero):
    client, _app, _sessions, _mp = zero
    for headers in ({}, bearer("anything")):
        r = client.get("/v1/instances", headers=headers)
        assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code in (200, 503)


def test_allow_no_auth_is_never_implied(zero):
    client, _app, _sessions, _mp = zero
    assert client.get("/v1/instances").status_code == 401


def test_allow_no_auth_explicit_opens_with_warning(tmp_path, crypto, monkeypatch):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WGOCTOPUS_API_ALLOW_NO_AUTH", "true")
    monkeypatch.setenv("WGOCTOPUS_AGENT_IMAGE_STORE_DIR", str(tmp_path / "images"))
    url = f"sqlite:///{tmp_path / 'open.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    with mock.patch("wgoctopus_orch.api.log") as log:
        app = create_app(session_factory=make_session_factory(engine), reconciler=RecordingReconciler(), crypto=crypto, migrate=False)
    assert any("API authentication disabled" in str(c) for c in log.warning.call_args_list)
    with TestClient(app) as client:
        assert client.get("/v1/instances").status_code == 200
    engine.dispose()


def test_unreadable_token_file_still_raises(tmp_path, crypto, monkeypatch):
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN_FILE", str(tmp_path / "missing"))
    with pytest.raises(RuntimeError, match="TOKEN_FILE"):
        create_app(session_factory=make_session_factory(make_engine(f"sqlite:///{tmp_path / 'x.db'}")),
                   reconciler=RecordingReconciler(), crypto=crypto, migrate=False)


def test_env_token_still_valid(tmp_path, crypto, monkeypatch):
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "env-tok")
    monkeypatch.setenv("WGOCTOPUS_AGENT_IMAGE_STORE_DIR", str(tmp_path / "images"))
    url = f"sqlite:///{tmp_path / 'e.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    app = create_app(session_factory=make_session_factory(engine), reconciler=RecordingReconciler(), crypto=crypto, migrate=False)
    with TestClient(app) as client:
        assert client.get("/v1/instances", headers=bearer("env-tok")).status_code == 200
        assert client.get("/v1/instances", headers=bearer("nope")).status_code == 401
        assert client.get("/v1/instances", headers={"Authorization": "env-tok"}).status_code == 401
        minted = api_tokens.mint_api_token(app.state.settings)
        assert client.get("/v1/instances", headers=bearer(minted)).status_code == 200
        assert client.get("/v1/instances", headers=bearer("env-tok")).status_code == 200  # env stays valid
    engine.dispose()


def test_minted_token_validates_and_plaintext_is_never_stored_or_leaked(zero, caplog):
    client, app, sessions, _mp = zero
    caplog.set_level(logging.DEBUG)
    live = app.state.settings
    token = api_tokens.mint_api_token(live)
    assert len(token) >= 43
    assert client.get("/v1/instances", headers=bearer(token)).status_code == 200
    assert client.get("/v1/instances", headers=bearer(token + "x")).status_code == 401
    assert client.get("/v1/instances", headers=bearer(token[:-1])).status_code == 401
    digest = api_tokens.hash_token(token)
    with sessions() as s:
        stored = repr([(r.key, r.value, r.encrypted) for r in s.scalars(select(Setting))])
        history = repr([(h.old_value, h.new_value) for h in s.scalars(select(SettingHistory))])
        events = repr([e.data for e in s.scalars(select(Event))])
        assert token not in stored + history + events
        assert digest not in history + events  # hash is a secret setting: encrypted at rest
        assert s.get(Setting, "api_token_hash").encrypted is True
    texts = [client.get(p, headers=bearer(token)).text for p in ("/v1/instances", "/v1/nodes", "/v1/events", "/healthz", "/readyz")]
    assert not any(token in t or digest in t for t in texts)
    assert token not in caplog.text and digest not in caplog.text
    assert live.view()["api_token_hash"] == {"source": "db", "locked": False, "restart_required": False, "set": True}


def test_remint_replaces_previous(zero):
    client, app, _sessions, _mp = zero
    first = api_tokens.mint_api_token(app.state.settings)
    second = api_tokens.mint_api_token(app.state.settings)
    assert client.get("/v1/instances", headers=bearer(first)).status_code == 401
    assert client.get("/v1/instances", headers=bearer(second)).status_code == 200


def test_every_candidate_is_compared_without_early_exit():
    live = mock.Mock()
    live.get.return_value.value = api_tokens.hash_token("stored-tok")
    with mock.patch.object(api_tokens.hmac, "compare_digest", wraps=api_tokens.hmac.compare_digest) as cmp:
        assert api_tokens.verify_api_token("env-tok", "env-tok", live) is True  # matches the first candidate
    assert cmp.call_count == 2
    with mock.patch.object(api_tokens.hmac, "compare_digest", wraps=api_tokens.hmac.compare_digest) as cmp:
        assert api_tokens.verify_api_token("stored-tok", "env-tok", live) is True
        assert api_tokens.verify_api_token("wrong", "env-tok", live) is False
        assert api_tokens.verify_api_token("", "env-tok", live) is False
    assert cmp.call_count == 4  # empty presented short-circuits only the empty token


def test_non_ascii_token_is_just_invalid(zero):
    _client, app, _sessions, _mp = zero
    api_tokens.mint_api_token(app.state.settings)
    assert api_tokens.verify_api_token("t\u00f6k", "env-t\u00f6k", app.state.settings) is False
    assert api_tokens.verify_api_token("env-t\u00f6k", "env-t\u00f6k", app.state.settings) is True
