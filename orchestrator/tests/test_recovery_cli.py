import io
import logging
import sys

import pytest
from api_helpers import RecordingReconciler
from fastapi.testclient import TestClient
from sqlalchemy import select

from wgoctopus_orch import api_tokens, keystore, webauth
from wgoctopus_orch.__main__ import main
from wgoctopus_orch.api import create_app
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import ApiToken, Event, WebAccount, WebSession

PW = "recovered-password-12"
CLEAR = ("WGOCTOPUS_API_TOKEN", "WGOCTOPUS_API_TOKEN_FILE", "WGOCTOPUS_API_ALLOW_NO_AUTH", "WGOCTOPUS_WEB_ADMIN_PASSWORD",
         "WGOCTOPUS_WEB_ADMIN_USERNAME", "WGOCTOPUS_WEB_ENABLED", "WGOCTOPUS_OIDC_ISSUER", "WGOCTOPUS_MASTER_KEY",
         "WGOCTOPUS_MASTER_KEY_FILE")


@pytest.fixture
def cli(tmp_path, monkeypatch, capsys):
    for name in CLEAR:
        monkeypatch.delenv(name, raising=False)
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("WGOCTOPUS_DATA_DIR", str(data))
    monkeypatch.setenv("WGOCTOPUS_WEB_COOKIE_SECURE", "false")
    monkeypatch.setenv("WGOCTOPUS_AGENT_IMAGE_STORE_DIR", str(tmp_path / "images"))
    url = f"sqlite:///{data / 'o.db'}"
    monkeypatch.setenv("WGOCTOPUS_DATABASE_URL", url)
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    pwfile = tmp_path / "pw"
    pwfile.write_text(PW + "\n")

    def run(*args):
        monkeypatch.setattr(sys, "argv", ["wgoctopus-orch", *args, "--db", url])
        code = main()
        out = capsys.readouterr()
        return code, out.out, out.err

    def app():
        return TestClient(create_app(session_factory=sessions, reconciler=RecordingReconciler(),
                                     crypto=keystore.crypto_for_url(url), migrate=False), follow_redirects=False)

    yield run, sessions, data, pwfile, app, url, monkeypatch
    engine.dispose()


def accounts(sessions):
    with sessions() as s:
        return s.scalars(select(WebAccount).where(WebAccount.password_hash.is_not(None))).all()


def test_reset_admin_creates_admin_and_closes_setup(cli, caplog):
    run, sessions, data, pwfile, app, _url, _mp = cli
    caplog.set_level(logging.DEBUG)
    with app() as client:  # zero state: setup is active
        assert (data / "setup.token").exists()
        assert client.get("/setup").status_code == 200
    code, out, err = run("reset-admin", "--password-file", str(pwfile))
    assert code == 0 and PW not in out + err and not (data / "setup.token").exists()
    [admin] = accounts(sessions)
    assert admin.username == "admin" and admin.role == "admin" and admin.enabled
    assert webauth.verify_password(PW, admin.password_hash)
    with sessions() as s:
        event = s.scalar(select(Event).where(Event.kind == "web_account.created"))
        assert event.data == {"actor": "cli"}
    with app() as client:
        assert not (data / "setup.token").exists() and client.get("/setup").status_code == 404
        assert client.post("/auth/login", json={"username": "admin", "password": PW}).status_code == 200
    assert PW not in caplog.text


def test_deleting_all_admins_reenters_setup(cli):
    run, sessions, data, pwfile, app, _url, _mp = cli
    assert run("reset-admin", "--password-file", str(pwfile))[0] == 0
    with sessions.begin() as s:
        for account in s.scalars(select(WebAccount)):
            s.delete(account)
    with app() as client:
        assert (data / "setup.token").exists() and client.get("/setup").status_code == 200


def test_reset_existing_admin_enables_revokes_sessions_and_warns_about_env(cli):
    run, sessions, data, pwfile, _app, _url, mp = cli
    with sessions.begin() as s:
        account = webauth.create_account(s, "admin", "old-password-1234", "admin")
        other = webauth.create_account(s, "other", "other-password-12", "viewer")
        account.role, account.web_enabled, account.status = "viewer", False, "disabled"
        ids = account.id, other.id
    store = webauth.SessionStore(sessions, ttl_seconds=60, idle_seconds=60)
    for ident in ids:
        store.create(ident, "1.1.1.1")
    mp.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", "env-password-123456")
    (data / "setup.token").write_text("stale")
    code, out, err = run("reset-admin", "--password-file", str(pwfile))
    assert code == 0 and "re-applies" in err and PW not in out + err
    assert not (data / "setup.token").exists()
    with sessions() as s:
        admin = s.scalar(select(WebAccount).where(WebAccount.username == "admin"))
        assert (admin.role, admin.enabled, admin.status, admin.source) == ("admin", True, "enabled", "local")
        assert webauth.verify_password(PW, admin.password_hash)
        assert [r.account_id for r in s.scalars(select(WebSession))] == [s.scalar(select(WebAccount.id).where(WebAccount.username == "other"))]


def test_reset_admin_reads_stdin_and_custom_username(cli):
    run, sessions, _data, _pwfile, _app, _url, mp = cli
    mp.setattr(sys, "stdin", io.StringIO(PW + "\n"))
    code, out, err = run("reset-admin", "--username", "Ops")
    assert code == 0 and PW not in out + err
    assert [a.username for a in accounts(sessions)] == ["ops"]


def test_reset_admin_rejects_weak_password(cli):
    run, sessions, _data, pwfile, _app, _url, _mp = cli
    pwfile.write_text("short\n")
    code, out, err = run("reset-admin", "--password-file", str(pwfile))
    assert code == 1 and "error:" in err and "short" not in out + err
    assert accounts(sessions) == []
    assert run("reset-admin", "--password-file", str(pwfile.parent / "missing"))[0] == 1


def test_reset_token_creates_named_token_and_keeps_others(cli, caplog):
    run, sessions, _data, _pwfile, _app, _url, _mp = cli
    caplog.set_level(logging.DEBUG)
    code, out, err = run("reset-token")
    token = out.strip()
    assert code == 0 and token.startswith("wgo_") and token not in err and "wgoctopus_api_token" in err.lower()
    assert api_tokens.verify_api_token(token, None, sessions)
    code, out2, _err = run("reset-token")
    new = out2.strip()
    assert new != token and api_tokens.verify_api_token(new, None, sessions) and api_tokens.verify_api_token(token, None, sessions)
    with sessions() as s:
        names = [r.name for r in s.scalars(select(ApiToken))]
    assert len(names) == 2 and all(n.startswith("cli-") and n[:4] == "cli-" for n in names)
    assert token not in caplog.text and new not in caplog.text


def test_reset_token_revoke_others(cli):
    run, sessions, _data, _pwfile, _app, _url, _mp = cli
    old = api_tokens.mint_api_token(sessions, "keep-me-not")
    code, out, err = run("reset-token", "--revoke-others")
    new = out.strip()
    assert code == 0 and "revoked 1" in err and "wgoctopus_api_token" in err.lower()
    assert api_tokens.verify_api_token(new, None, sessions) and not api_tokens.verify_api_token(old, None, sessions)
