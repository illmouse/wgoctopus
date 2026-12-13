import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from wgoctopus_orch.alerts import AlertDispatcher, TelegramNotifier
from wgoctopus_orch.settings_registry import build_settings, describe
from wgoctopus_orch.settings_store import load_all, set_value, validate_value

KEY = "telegram_message_thread_id"
ENV = "WGOCTOPUS_TELEGRAM_MESSAGE_THREAD_ID"


@pytest.mark.parametrize("value", ["0", "-1", "1.5", "abc", True])
def test_topic_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        validate_value(KEY, value)
    with pytest.raises(ValueError):
        build_settings({ENV: str(value)})


def test_topic_setting_persistence_and_precedence(session):
    assert build_settings({}).telegram_message_thread_id is None
    set_value(session, KEY, "123", "test", env={})
    rows = load_all(session)
    assert build_settings({}, rows).telegram_message_thread_id == 123
    assert build_settings({ENV: "456"}, rows).telegram_message_thread_id == 456
    assert build_settings({ENV: " "}, rows).telegram_message_thread_id is None
    item = next(item for item in describe({}, rows) if item.key == KEY)
    assert item.restart_required and item.value == 123
    set_value(session, KEY, "", "test", env={})
    assert build_settings({}, load_all(session)).telegram_message_thread_id is None


@pytest.mark.parametrize("topic", [None, 42])
def test_topic_on_all_recipients_and_test_send(topic):
    payloads = []

    def respond(request):
        payloads.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
            notifier = TelegramNotifier("token", "1,2", client=client, message_thread_id=topic)
            await notifier.send("alert", buttons=[[('ok', 'data')]])
            await AlertDispatcher(None, notifier).send_test()

    asyncio.run(run())
    assert [p["chat_id"] for p in payloads] == ["1", "2", "1", "2"]
    for payload in payloads:
        if topic is None:
            assert "message_thread_id" not in payload
        else:
            assert payload["message_thread_id"] == topic


def test_startup_wires_persisted_topic(tmp_path, crypto, monkeypatch):
    from test_smoke import build

    monkeypatch.setenv("WGOCTOPUS_TELEGRAM_TOKEN", "fake-token")
    monkeypatch.setenv("WGOCTOPUS_TELEGRAM_CHAT_ID", "123")
    monkeypatch.setenv("WGOCTOPUS_TELEGRAM_BUTTONS", "false")
    monkeypatch.setenv("WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS", "false")
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as session:
        set_value(session, KEY, 789, "test", env={})
    with TestClient(app):
        assert app.state.alerts.notifier.message_thread_id == 789
    engine.dispose()
