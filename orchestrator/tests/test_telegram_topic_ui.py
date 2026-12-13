"""Settings UI coverage for optional Telegram forum topics."""

import asyncio

import pytest
from fastapi.testclient import TestClient

from wgoctopus_orch import webauth
from wgoctopus_orch.api import create_app
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head


class Reconciler:
    def __init__(self):
        self._kick = asyncio.Event()

    def status(self):
        return {}

    async def run(self, stop):
        await stop.wait()


@pytest.mark.parametrize("locked", [False, True])
def test_topic_settings_form(tmp_path, crypto, monkeypatch, locked):
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "test-admin-token")
    monkeypatch.setenv("WGOCTOPUS_WEB_COOKIE_SECURE", "false")
    if locked:
        monkeypatch.setenv("WGOCTOPUS_TELEGRAM_MESSAGE_THREAD_ID", "77")
    else:
        monkeypatch.delenv("WGOCTOPUS_TELEGRAM_MESSAGE_THREAD_ID", raising=False)
    url = f"sqlite:///{tmp_path / 'topic.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", "long-enough-password", "admin")
    app = create_app(session_factory=sessions, reconciler=Reconciler(), crypto=crypto, migrate=False)
    with TestClient(app, follow_redirects=False) as client:
        assert client.post("/auth/login", json={"username": "admin", "password": "long-enough-password"}).status_code == 200
        csrf = client.get("/auth/me").json()["csrf_token"]
        page = client.get("/ui/settings?section=telegram")
        assert page.status_code == 200
        assert page.text.index("telegram_chat_id") < page.text.index("telegram_message_thread_id")
        assert "Optional topic ID for a Telegram forum group" in page.text
        headers = {"Authorization": "Bearer test-admin-token"}
        if locked:
            assert 'name="v.telegram_message_thread_id"' not in page.text
            for value in ("42", ""):
                response = client.post("/ui/settings-group/telegram", data={"_csrf": csrf, "v.telegram_message_thread_id": value})
                assert response.status_code == 303
                item = client.get("/v1/settings/telegram_message_thread_id", headers=headers).json()
                assert item["value"] == 77 and item["locked"] and item["source"] == "env"
        else:
            assert 'name="v.telegram_message_thread_id" value=""' in page.text
            response = client.post("/ui/settings-group/telegram", data={"_csrf": csrf, "v.telegram_token": "secret-token", "v.telegram_chat_id": "-123"})
            assert response.status_code == 303
            for value in ("42", ""):
                response = client.post("/ui/settings-group/telegram", data={"_csrf": csrf, "v.telegram_message_thread_id": value, "v.telegram_token": "", "v.telegram_chat_id": ""})
                assert response.status_code == 303, response.text
                page = client.get("/ui/settings?section=telegram")
                assert f'name="v.telegram_message_thread_id" value="{value}"' in page.text
                assert client.get("/v1/settings/telegram_token", headers=headers).json()["set"]
                assert client.get("/v1/settings/telegram_chat_id", headers=headers).json()["value"] == "-123"
    engine.dispose()
