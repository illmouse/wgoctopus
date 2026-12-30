from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from wgoctopus_bot import handlers
from wgoctopus_bot.api import OrchApi
from wgoctopus_bot.i18n import t
from wgoctopus_bot.router import Actor, Toast, handle_callback, handle_input
from wgoctopus_bot.screens import powers_screen, user_card


@pytest.mark.asyncio
@pytest.mark.parametrize("used,shown", [(None, "—"), (0, "0"), (2, "2")])
async def test_devices_callback_shows_actual_usage(used, shown):
    api = SimpleNamespace(
        resolve=AsyncMock(return_value={"username": "alice", "role": "user"}),
        get_user=AsyncMock(return_value={"config_limit": 3}),
        devices=AsyncMock(return_value=[]),
        user_instances=AsyncMock(return_value=[{"id": 1, "name": "test", "effective_device_limit": 3, "devices_used": used}]),
    )
    query = SimpleNamespace(data="menu:devices", answer=AsyncMock(), edit_message_text=AsyncMock())
    user = SimpleNamespace(id=1, username="alice", language_code="en")
    message = SimpleNamespace(chat=SimpleNamespace(type="private"))
    update = SimpleNamespace(callback_query=query, effective_user=user, effective_message=message)
    context = SimpleNamespace(application=SimpleNamespace(bot_data={"api": api, "config": None}))
    await handlers.callback(update, context)
    assert f"{shown}/3" in query.edit_message_text.await_args.args[0]
    query.answer.assert_awaited_once()


@pytest.mark.asyncio
async def test_old_api_does_not_submit_limit_request():
    api = SimpleNamespace(user_instances=AsyncMock(return_value=[{"id": 1, "name": "test"}]), create_request=AsyncMock())
    actor = Actor("alice", 1, "user")
    for result in (await handle_callback("reqlim", actor, api), await handle_callback("liminst:1", actor, api), await handle_input("limit_req", {"instance_id": 1}, actor, api, "5", None)):
        assert isinstance(result, Toast) and result.text == t("en", "limit_api_incompatible")
    api.create_request.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("error,expected", [
    ({"type": "extra_forbidden", "loc": ["body", "instance_id"]}, "limit_api_incompatible"),
    ({"msg": "invalid"}, "api_error"),
])
async def test_422_does_not_retry_old_contract(error, expected):
    calls = []
    def respond(request):
        calls.append(request)
        if request.method == "GET":
            return httpx.Response(200, json=[{"id": 1, "name": "test", "effective_device_limit": 3}])
        return httpx.Response(422, json={"detail": [error]})
    async with httpx.AsyncClient(base_url="http://test", transport=httpx.MockTransport(respond)) as client:
        result = await handle_input("limit_req", {"instance_id": 1}, Actor("alice", 1, "user"), OrchApi("http://test", "token", client), "5", None)
    assert result.text == t("en", expected)
    assert [r.method for r in calls] == ["GET", "POST"]
    assert b'"instance_id":1' in calls[-1].content


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["callback", "text"])
async def test_unexpected_error_is_visible_and_does_not_log_secret(kind, caplog):
    api = SimpleNamespace(resolve=AsyncMock(side_effect=RuntimeError("super-secret")))
    query = SimpleNamespace(data="menu:devices", answer=AsyncMock()) if kind == "callback" else None
    message = SimpleNamespace(text="anything", reply_text=AsyncMock(), chat=SimpleNamespace(type="private"))
    user = SimpleNamespace(id=1, username="alice", language_code="en")
    update = SimpleNamespace(callback_query=query, effective_user=user, effective_message=message)
    context = SimpleNamespace(application=SimpleNamespace(bot_data={"api": api, "config": None}))
    await getattr(handlers, kind)(update, context)
    if query:
        query.answer.assert_awaited_once_with(t("en", "unexpected_error"), show_alert=True)
    else:
        message.reply_text.assert_awaited_once_with(t("en", "unexpected_error"))
    assert "super-secret" not in caplog.text


def test_other_quota_screens_do_not_invent_zero():
    instance = {"id": 1, "name": "test", "effective_device_limit": 3}
    assert "—/3" in powers_screen("en", {"username": "alice"}, [], [], [instance]).text
    assert "—/3" in user_card("en", {"username": "alice"}, [instance]).text
