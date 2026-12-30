import asyncio

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from wgoctopus_orch import bot_notifications, service_users, webauth
from wgoctopus_orch.api import create_app
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import BotUser, Instance, TelegramNotification, UserInstanceAccess, UserRequest


def create_limit_request(session):
    user = session.scalar(select(BotUser).where(BotUser.tg_id == 101))
    instance = Instance(name="test", listen_port=12345, address="10.0.0.1/24", private_key_enc="x", public_key="x", obfuscation={})
    session.add(instance)
    session.flush()
    session.add(UserInstanceAccess(user_id=user.id, instance_id=instance.id))
    session.flush()
    return service_users.create_request(session, "limit", 101, "alice", None, None, 5, instance_id=instance.id)


@pytest.fixture
def web_client(tmp_path, crypto, monkeypatch):
    class Reconciler:
        def __init__(self):
            self._kick = asyncio.Event()

        def status(self):
            return {}

        def scrapes(self):
            return {}

        async def run(self, stop):
            await stop.wait()

    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "test-admin-token")
    monkeypatch.setenv("WGOCTOPUS_WEB_COOKIE_SECURE", "false")
    url = f"sqlite:///{tmp_path / 'web.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    app = create_app(session_factory=sessions, reconciler=Reconciler(), crypto=crypto, migrate=False)
    with sessions.begin() as session:
        webauth.create_account(session, "admin", "long-enough-password", "admin")
    with TestClient(app, follow_redirects=False) as client:
        yield client, sessions
    engine.dispose()


@pytest.mark.parametrize("action,status", [("approve", "approved"), ("decline", "declined")])
def test_authenticated_web_limit_decision_queues_once(web_client, action, status):
    client, sessions = web_client
    with sessions.begin() as session:
        session.add(BotUser(username="alice", tg_id=101, config_limit=2, language="en"))
        session.flush()
        request = create_limit_request(session)
        request_id = request.id

    assert client.post("/auth/login", json={"username": "admin",
                                             "password": "long-enough-password"}).status_code == 200
    csrf = client.get("/auth/me").json()["csrf_token"]
    url = f"/ui/requests/{request_id}/{action}"
    headers = {"X-CSRF-Token": csrf}
    result = client.post(url, data={"default_limit": "3"}, headers=headers)
    assert result.status_code == 204, result.text
    with sessions() as session:
        row = session.scalar(select(TelegramNotification).where(
            TelegramNotification.request_id == request_id))
        assert row is not None
        assert (row.status, row.attempts, row.kind, row.tg_id) == ("pending", 0, f"limit_{status}", 101)
        original = (row.id, row.payload, row.next_attempt_at, row.language)
        assert session.get(UserRequest, request_id).status == status
        assert session.scalar(select(BotUser).where(BotUser.tg_id == 101)).config_limit == 2
        assert session.scalar(select(UserInstanceAccess)).device_limit == (5 if action == "approve" else None)

    repeated = client.post(url, data={"default_limit": "3"}, headers=headers)
    assert repeated.status_code != 204
    with sessions() as session:
        rows = session.scalars(select(TelegramNotification).where(
            TelegramNotification.request_id == request_id)).all()
        assert len(rows) == 1
        row = rows[0]
        assert (row.id, row.payload, row.next_attempt_at, row.language) == original
        assert (row.status, row.attempts, row.kind, row.tg_id) == ("pending", 0, f"limit_{status}", 101)


@pytest.mark.parametrize("decision", ["approved", "declined"])
def test_web_limit_decision_queues_notification(session, decision):
    session.add(BotUser(username="alice", tg_id=101, config_limit=2, language="en"))
    session.commit()
    request = create_limit_request(session)
    if decision == "approved":
        service_users.approve_request(session, request.id, None, None)
    else:
        service_users.decline_request(session, request.id, None, None)
    rows = bot_notifications.claim(session)
    assert len(rows) == 1
    assert rows[0].kind == f"limit_{decision}"
    assert rows[0].tg_id == 101
    assert rows[0].language == "en"
    if decision == "approved":
        assert rows[0].payload["limit"] == 5
    assert bot_notifications.acknowledge(session, rows[0].id, rows[0].attempts, ok=True)[1]


@pytest.mark.parametrize("decision", ["approved", "declined"])
def test_bot_inline_limit_decision_does_not_queue(session, decision):
    session.add(BotUser(username="alice", tg_id=101, config_limit=2))
    session.commit()
    request = create_limit_request(session)
    if decision == "approved":
        service_users.approve_request(session, request.id, 42, "admin", notify_telegram=False)
    else:
        service_users.decline_request(session, request.id, 42, "admin", notify_telegram=False)
    assert bot_notifications.claim(session) == []


def test_web_displays_unlimited_limit_requests(web_client):
    client, sessions = web_client
    with sessions.begin() as session:
        session.add(UserRequest(type="limit", status="pending", tg_id=991,
                                username="unlimited_user", instance_name="quota-server",
                                previous_limit=3, requested_limit=-1))
    assert client.post("/auth/login", json={"username": "admin",
                                             "password": "long-enough-password"}).status_code == 200
    for path in ("/ui/", "/ui/requests"):
        response = client.get(path)
        assert response.status_code == 200
        assert "quota-server" in response.text and "∞" in response.text
