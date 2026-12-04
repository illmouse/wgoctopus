import logging
import re
import stat
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from api_helpers import RecordingReconciler
from fastapi.testclient import TestClient
from sqlalchemy import select

from wgoctopus_orch import webauth
from wgoctopus_orch.api import create_app
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import Event, WebAccount, WebSession

PW = "first-admin-password-1"
CLEAR = ("WGOCTOPUS_API_TOKEN", "WGOCTOPUS_API_TOKEN_FILE", "WGOCTOPUS_API_ALLOW_NO_AUTH", "WGOCTOPUS_WEB_ADMIN_PASSWORD",
         "WGOCTOPUS_WEB_ADMIN_USERNAME", "WGOCTOPUS_WEB_ENABLED", "WGOCTOPUS_OIDC_ENABLED", "WGOCTOPUS_DATABASE_URL")


@pytest.fixture
def zero(tmp_path, crypto, monkeypatch):
    for name in CLEAR:
        monkeypatch.delenv(name, raising=False)
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("WGOCTOPUS_DATA_DIR", str(data))
    monkeypatch.setenv("WGOCTOPUS_WEB_COOKIE_SECURE", "false")
    monkeypatch.setenv("WGOCTOPUS_AGENT_IMAGE_STORE_DIR", str(tmp_path / "images"))
    url = f"sqlite:///{data / 'o.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)

    def start():
        return TestClient(create_app(session_factory=sessions, reconciler=RecordingReconciler(), crypto=crypto, migrate=False),
                          follow_redirects=False)

    yield start, sessions, data / "setup.token", monkeypatch
    engine.dispose()


def form_csrf(client):
    r = client.get("/setup")
    assert r.status_code == 200
    return re.search(r'name="_csrf" value="([^"]+)"', r.text).group(1)


def submit(client, token, *, username="admin", password=PW, confirm=None, csrf=None):
    return client.post("/setup", data={"_csrf": csrf or form_csrf(client), "token": token, "username": username,
                                       "password": password, "confirm": password if confirm is None else confirm})


def admins(sessions):
    with sessions() as s:
        return s.scalars(select(WebAccount).where(WebAccount.role == "admin", WebAccount.password_hash.is_not(None))).all()


def test_zero_env_enters_setup_and_gates(zero, caplog):
    start, _sessions, path, _mp = zero
    caplog.set_level(logging.DEBUG)
    with start() as client:
        token = path.read_text().strip()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert len(token) >= 40
        lines = [r.getMessage() for r in caplog.records if token in r.getMessage()]
        assert len(lines) == 1 and lines[0].startswith("Setup required: open /setup and enter the token from ")
        assert str(path) in lines[0]
        for url in ("/", "/login", "/ui/", "/ui/users"):
            r = client.get(url)
            assert r.status_code == 303 and r.headers["location"] == "/setup"
        r = client.get("/v1/instances")
        assert r.status_code == 503 and r.json() == {"error": "setup_required"}
        assert client.post("/auth/login", json={}).status_code == 503
        assert client.get("/healthz").json() == {"status": "ok"}
        assert client.get("/readyz").status_code == 200
        assert client.get("/static/app.css").status_code == 200
        page = client.get("/setup")
        assert page.status_code == 200 and token not in page.text and token not in str(page.headers)


def test_token_regenerated_each_start(zero):
    start, _sessions, path, _mp = zero
    with start():
        first = path.read_text()
    with start():
        assert path.read_text() != first


def test_wrong_token_generic_403_and_throttle(zero):
    start, sessions, path, _mp = zero
    with start() as client:
        good = path.read_text().strip()
        for _ in range(5):
            r = submit(client, "wrong-token")
            assert r.status_code == 403 and "wrong-token" not in r.text
        r = submit(client, good)  # locked out even with the right token
        assert r.status_code == 429 and r.headers["retry-after"]
        assert admins(sessions) == [] and path.exists()


def test_missing_or_bad_csrf_is_rejected(zero):
    start, sessions, path, _mp = zero
    with start() as client:
        token = path.read_text().strip()
        form_csrf(client)
        assert submit(client, token, csrf="forged").status_code == 403
        assert admins(sessions) == []


def test_setup_creates_admin_logs_in_and_closes(zero, caplog):
    start, sessions, path, _mp = zero
    caplog.set_level(logging.DEBUG)
    with start() as client:
        token = path.read_text().strip()
        r = submit(client, token, username="Boss")
        assert r.status_code == 303 and r.headers["location"] == "/ui/"
        assert token not in r.text and token not in str(r.headers) and PW not in str(r.headers)
        assert not path.exists()
        assert client.get("/ui/").status_code == 200  # auto-login cookie
        assert client.get("/setup").status_code == 404
        assert client.post("/setup", data={"token": token}).status_code == 404
        assert client.get("/login").status_code == 303 and client.get("/login").headers["location"] == "/ui/"
        assert client.get("/v1/instances").status_code == 401  # normal behaviour is back
        assert client.post("/auth/login", json={"username": "boss", "password": PW}).status_code == 200
        assert sum(token in r.getMessage() for r in caplog.records) == 1
        assert PW not in caplog.text
    [admin] = admins(sessions)
    assert admin.username == "boss" and admin.source == "local" and admin.role == "admin"
    with sessions() as s:
        event = s.scalar(select(Event).where(Event.kind == "web_account.created"))
        assert event.data == {"actor": "setup"} and PW not in str(event.data)


def test_second_start_does_not_enter_setup(zero, caplog):
    start, _sessions, path, _mp = zero
    with start() as client:
        assert submit(client, path.read_text().strip()).status_code == 303
    caplog.clear()
    with start() as client:
        assert not path.exists()
        assert client.get("/setup").status_code == 404
        assert "Setup required" not in caplog.text
        assert client.get("/login").status_code == 200


def test_stale_token_file_removed_when_admin_exists(zero):
    start, sessions, path, _mp = zero
    with sessions.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
    path.write_text("stale\n")
    with start():
        assert not path.exists()


def test_env_admin_password_never_enters_setup(zero, caplog):
    start, _sessions, path, mp = zero
    mp.setenv("WGOCTOPUS_WEB_ADMIN_PASSWORD", "env-password-123456")
    with start() as client:
        assert not path.exists() and "Setup required" not in caplog.text
        assert client.get("/setup").status_code == 404
        assert client.get("/login").status_code == 200
        assert client.post("/auth/login", json={"username": "admin", "password": "env-password-123456"}).status_code == 200


def test_oidc_deployment_never_enters_setup(zero):
    start, _sessions, path, mp = zero
    mp.setenv("WGOCTOPUS_OIDC_ENABLED", "true")
    mp.setenv("WGOCTOPUS_OIDC_ISSUER", "https://idp.example.com")
    mp.setenv("WGOCTOPUS_OIDC_CLIENT_ID", "x")
    mp.setenv("WGOCTOPUS_OIDC_CLIENT_SECRET", "y")
    mp.setenv("WGOCTOPUS_OIDC_REDIRECT_URL", "https://o.example.com/auth/oidc/callback")
    mp.setenv("WGOCTOPUS_OIDC_ROLE_MAP", "g=admin")
    with start() as client:
        assert not path.exists() and client.get("/setup").status_code == 404


def test_existing_api_token_keeps_v1_during_setup(zero):
    start, _sessions, path, mp = zero
    mp.setenv("WGOCTOPUS_API_TOKEN", "tok")
    with start() as client:
        assert path.exists()
        assert client.get("/v1/instances", headers={"Authorization": "Bearer tok"}).status_code == 200
        assert client.get("/v1/instances").status_code == 401


def test_web_disabled_has_no_setup(zero):
    start, _sessions, path, mp = zero
    mp.setenv("WGOCTOPUS_WEB_ENABLED", "false")
    with start() as client:
        assert not path.exists()
        assert client.get("/v1/instances").status_code == 401
        assert client.get("/setup").status_code == 404


@pytest.mark.parametrize("kwargs,text", [({"password": "short"}, "at least 12"),
                                         ({"confirm": "different-password-9"}, "do not match"),
                                         ({"username": "x" * 70}, "valid username")])
def test_invalid_fields_rerender_without_echo(zero, kwargs, text):
    start, sessions, path, _mp = zero
    with start() as client:
        token = path.read_text().strip()
        r = submit(client, token, **kwargs)
        assert r.status_code == 422 and text in r.text
        assert token not in r.text and PW not in r.text and "different-password-9" not in r.text
        assert admins(sessions) == [] and path.exists()


def test_concurrent_submits_create_exactly_one_admin(zero):
    start, sessions, path, _mp = zero
    with start() as client:
        token = path.read_text().strip()
        csrf = form_csrf(client)
        barrier = threading.Barrier(4)

        def go(i):
            barrier.wait()
            return submit(client, token, username=f"admin{i}", csrf=csrf).status_code
        with ThreadPoolExecutor(4) as pool:
            codes = list(pool.map(go, range(4)))
        assert sorted(codes) == [303, 404, 404, 404]
    assert len(admins(sessions)) == 1
    with sessions() as s:
        assert len(s.scalars(select(WebSession)).all()) == 1


def test_no_data_dir_logs_token_only(zero, caplog, tmp_path):
    start, _sessions, path, mp = zero
    mp.delenv("WGOCTOPUS_DATA_DIR")
    mp.setenv("WGOCTOPUS_DATABASE_URL", "sqlite:///:memory:")
    with start() as client:
        assert not path.exists()
        assert "Setup required" in caplog.text
        token = re.search(r"once[^:]*: (\S+)", caplog.text).group(1)
        assert submit(client, token).status_code == 303
