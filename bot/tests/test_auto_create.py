from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fakes import FakeApi

from wgoctopus_bot.router import (
    Actor,
    AskInput,
    ShowScreen,
    Toast,
    cmd_create,
    handle_callback,
    handle_input,
)

CFG = SimpleNamespace(bot_instance='test')


@pytest.mark.asyncio
@pytest.mark.parametrize('path', ['button', 'command', 'legacy_command', 'legacy_input'])
async def test_every_creation_path_omits_name_and_shows_server_name(path):
    api = FakeApi()
    actor = Actor('alice', 1, 'user', 'en')
    api.create_device = AsyncMock(return_value={
        'id': 42, 'name': 'abc123ef', 'owner': 'alice', 'enabled': True, 'allowed_ip': '10.0.0.2'})
    if path == 'button':
        result = await handle_callback('create:self', actor, api, CFG)
    elif path == 'legacy_input':
        result = await handle_input('create_name', {'instance_id': 9}, actor, api, 'Old-name', CFG)
    else:
        result = await cmd_create(actor, api, CFG, 'device_5' if path == 'legacy_command' else None)
    assert isinstance(result, ShowScreen)
    assert 'abc123ef' in result.screen.text
    api.create_device.assert_awaited_once_with('alice', 9)


@pytest.mark.asyncio
async def test_picker_creates_without_prompt_and_checks_instance_access():
    api = FakeApi()
    api.instances_data.append({'id': 10, 'name': 'second'})
    actor = Actor('alice', 1, 'user', 'en')
    api.create_device = AsyncMock(return_value={
        'id': 42, 'name': 'abc123ef', 'owner': 'alice', 'enabled': True})
    picker = await handle_callback('create:self', actor, api, CFG)
    assert isinstance(picker, ShowScreen)
    api.create_device.assert_not_awaited()
    created = await handle_callback('cinst:10:old-name', actor, api, CFG)
    assert isinstance(created, ShowScreen) and 'abc123ef' in created.screen.text
    api.create_device.assert_awaited_once_with('alice', 10)
    api.create_device.reset_mock()
    denied = await handle_callback('cinst:999', actor, api, CFG)
    assert isinstance(denied, Toast) and denied.alert
    api.create_device.assert_not_awaited()


@pytest.mark.asyncio
async def test_rename_still_prompts_and_rejects_other_owner():
    api = FakeApi()
    alice, bob = Actor('alice', 1, 'user', 'en'), Actor('bob', 3, 'user', 'en')
    peer = await api.create_device('alice', 9, 'abc123ef')
    prompted = await handle_callback(f"ren:{peer['id']}", alice, api, CFG)
    assert isinstance(prompted, AskInput) and prompted.kind == 'rename'
    renamed = await handle_input('rename', prompted.payload, alice, api, 'My-phone', CFG)
    assert isinstance(renamed, ShowScreen) and 'My-phone' in renamed.screen.text
    denied = await handle_input('rename', prompted.payload, bob, api, 'Stolen', CFG)
    assert isinstance(denied, Toast) and denied.alert
    assert (await api.device(peer['id']))['name'] == 'My-phone'


@pytest.mark.asyncio
async def test_client_omits_name_on_wire():
    import json

    import httpx

    from wgoctopus_bot.api import OrchApi

    bodies = []
    def respond(request):
        bodies.append(json.loads(request.content))
        return httpx.Response(201, json={'name': 'abc123ef'})
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond), base_url='http://test') as client:
        api = OrchApi('http://test', 'token', client=client)
        assert (await api.create_device('alice', 9))['name'] == 'abc123ef'
        await api.create_device('alice', 9, 'Explicit')
    assert bodies == [{'instance_id': 9}, {'instance_id': 9, 'name': 'Explicit'}]
