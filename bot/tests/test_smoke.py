"""Fast component smoke checks for the bot.

Startup wiring plus one normal device flow against the in-memory orchestrator
fake. These are intentionally short normal-path checks, not an exhaustive suite.
"""

from types import SimpleNamespace

import pytest
from fakes import FakeApi

from wgoctopus_bot import __main__ as entry
from wgoctopus_bot.config import Config
from wgoctopus_bot.handlers import build_application
from wgoctopus_bot.router import (
    Actor,
    AskInput,
    ShowScreen,
    cmd_create,
    handle_callback,
    handle_input,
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


def test_build_application_registers_handlers():
    app = build_application(Config("123:abc", bot_instance="test"), FakeApi())
    assert app.handlers and app.post_init is not None


@pytest.mark.asyncio
async def test_mocked_device_create_flow():
    api = FakeApi()
    alice = Actor("alice", 1, "user")
    assert isinstance(await cmd_create(alice, api, CFG), ShowScreen)
    asked = await handle_callback("create:self", alice, api, CFG)
    assert isinstance(asked, AskInput)
    created = await handle_input(asked.kind, asked.payload, alice, api, "smoke-device", CFG)
    assert isinstance(created, ShowScreen)
    assert ("smoke-device", "alice") in [
        (device["name"], device["owner"]) for device in api.devices_data
    ]
