from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from telegram.error import TelegramError

from wgoctopus_bot import handlers
from wgoctopus_bot.api import ApiError, OrchApi
from wgoctopus_bot.router import Actor, ShowScreen, handle_callback


@pytest.mark.asyncio
@pytest.mark.parametrize('limit', [{}, {'effective_device_limit': None}])
async def test_devices_old_api(limit):
    api = SimpleNamespace(
        devices=AsyncMock(return_value=[]),
        get_user=AsyncMock(return_value={'config_limit': 3}),
        user_instances=AsyncMock(return_value=[{'id': 1, 'name': 'old', **limit}]),
    )
    result = await handle_callback('menu:devices', Actor('alice', 1, 'user'), api)
    assert isinstance(result, ShowScreen)
    assert '—/—' in result.screen.text


@pytest.mark.asyncio
@pytest.mark.parametrize('errors,code', [
    ([{'type': 'extra_forbidden', 'loc': ['body', 'instance_id']},
      {'type': 'missing', 'loc': ['body', 'username']}], 'request_failed'),
    ([], 'request_failed'),
    ([{'type': 'extra_forbidden', 'loc': ['body', 'instance_id']}], 'unsupported_instance_id'),
])
async def test_validation_errors_must_all_match(errors, code):
    transport = httpx.MockTransport(lambda request: httpx.Response(422, json={'detail': errors}))
    async with httpx.AsyncClient(base_url='http://test', transport=transport) as client:
        with pytest.raises(ApiError) as error:
            await OrchApi('http://test', 'token', client).create_request(instance_id=1)
    assert error.value.code == code


@pytest.mark.asyncio
@pytest.mark.parametrize('kind', ['callback', 'text'])
async def test_safe_logging_context_and_types(kind, caplog):
    api = SimpleNamespace(resolve=AsyncMock(side_effect=RuntimeError('secret-exception')))
    query = SimpleNamespace(data='secret-callback', answer=AsyncMock(side_effect=TelegramError('secret-report'))) if kind == 'callback' else None
    message = SimpleNamespace(text='secret-text', reply_text=AsyncMock(side_effect=TelegramError('secret-report')))
    user = SimpleNamespace(id=1, username='secret-user', language_code='en')
    update = SimpleNamespace(callback_query=query, effective_user=user, effective_message=message)
    context = SimpleNamespace(application=SimpleNamespace(bot_data={'api': api, 'config': None}))
    await getattr(handlers, kind)(update, context)
    assert f'in {kind}: RuntimeError' in caplog.text
    assert f'in {kind}: TelegramError' in caplog.text
    assert 'secret-' not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)
