"""Fast component smoke checks for the bot.

Startup wiring plus one normal device flow against the in-memory orchestrator
fake. These are intentionally short normal-path checks, not an exhaustive suite.
"""

import logging
from types import SimpleNamespace

import pytest
from fakes import FakeApi
from telegram.error import Forbidden

from wgoctopus_bot import __main__ as entry
from wgoctopus_bot.config import Config
from wgoctopus_bot.handlers import build_application
from wgoctopus_bot.notifications import deliver_once
from wgoctopus_bot.router import (
    Actor,
    ShowScreen,
    cmd_create,
    handle_callback,
)

CFG = SimpleNamespace(bot_instance="test", default_config_limit=3)


def test_main_builds_and_polls(monkeypatch):
    calls = {}

    class App:
        def run_polling(self, **kwargs):
            calls["poll"] = kwargs

    class Cfg:
        bot_log_level = "INFO"

    monkeypatch.setattr(entry.Config, "from_env", classmethod(lambda cls: Cfg()))
    monkeypatch.setattr(entry, "build_application", lambda cfg: App())
    entry.main()
    assert calls["poll"]["allowed_updates"] == ["message", "callback_query"]
    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING


def test_build_application_registers_handlers():
    app = build_application(Config("123:abc", bot_instance="test"), FakeApi())
    assert app.handlers and app.post_init is not None


@pytest.mark.asyncio
async def test_mocked_device_create_flow():
    api = FakeApi()
    alice = Actor("alice", 1, "user")
    assert isinstance(await cmd_create(alice, api, CFG), ShowScreen)
    created = await handle_callback("create:self", alice, api, CFG)
    assert isinstance(created, ShowScreen)
    assert api.devices_data[-1]["name"] in created.screen.text
    assert all(device["owner"] == "alice" for device in api.devices_data)


@pytest.mark.asyncio
async def test_approval_notification_delivery_closes_blocked_recipient():
    class Api:
        def __init__(self):
            self.rows = [
                {"id": 1, "tg_id": 1, "language": "en", "payload": {"limit": 3}, "attempts": 1},
                {"id": 2, "tg_id": 2, "language": "en", "payload": {"limit": 4}, "attempts": 1},
            ]
            self.acks = []

        async def claim_notifications(self, limit=1):
            return self.rows

        async def ack_notification(self, notification_id, *, attempts, ok, error=None,
                                   permanent=False):
            self.acks.append((notification_id, attempts, ok, permanent))

    class Bot:
        def __init__(self):
            self.sent = []

        async def send_message(self, tg_id, text, **kwargs):
            if tg_id == 1:
                raise Forbidden("Forbidden: bot was blocked by the user")
            self.sent.append((tg_id, "Access granted" in text))

    api, bot = Api(), Bot()
    assert await deliver_once(api, bot) == 1
    assert bot.sent == [(2, True)]
    assert api.acks == [(1, 1, False, True), (2, 1, True, False)]


@pytest.mark.asyncio
async def test_limit_request_sends_required_nullable_names():
    import json

    import httpx

    from wgoctopus_bot.api import OrchApi
    from wgoctopus_bot.i18n import t
    from wgoctopus_bot.router import Toast, handle_input

    requests = []

    def respond(request):
        if request.method == "GET":
            return httpx.Response(200, json=[{"id": 1, "name": "test", "effective_device_limit": 2}])
        payload = json.loads(request.content)
        requests.append(payload)
        if not {"first_name", "last_name"} <= payload.keys():
            return httpx.Response(422, json={"detail": "missing names"})
        return httpx.Response(200, json={"id": 1})

    async with httpx.AsyncClient(
        base_url="http://orchestrator", transport=httpx.MockTransport(respond)
    ) as client:
        api = OrchApi("http://orchestrator", "token", client)
        result = await handle_input("limit_req", {"instance_id": 1}, Actor("alice", 1, "user"), api, "5", CFG)

    assert isinstance(result, Toast)
    assert result.text == t("en", "request_sent")
    assert requests == [{
        "type": "limit", "tg_id": 1, "username": "alice",
        "first_name": None, "last_name": None, "requested_limit": 5, "instance_id": 1,
    }]
