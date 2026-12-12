import hashlib
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_smoke import BEARER, build

from wgoctopus_orch import service, service_users
from wgoctopus_orch.db import make_session_factory
from wgoctopus_orch.models import Event, Peer, User


def setup_instance(session, crypto):
    admin = User(username='hash_admin', role='admin', config_limit=-1, web_enabled=False)
    session.add(admin)
    session.flush()
    instance = service.create_instance(session, 'wg0', 51820, '10.77.0.1/24', crypto=crypto)
    return instance, admin


def test_hash_uses_public_key_and_case_insensitive_instance_collision(session, crypto, monkeypatch):
    instance, admin = setup_instance(session, crypto)
    private, public = service.generate_keypair()
    digest = hashlib.sha256(public.encode('ascii')).hexdigest()
    existing = service.add_peer(session, instance.id, digest[:8].upper(), owner=admin.username, crypto=crypto)
    monkeypatch.setattr(service, 'generate_keypair', lambda: (private, public))
    created = service.add_peer(session, instance.id, owner=admin.username, crypto=crypto)
    assert created.name == digest[:9]
    assert crypto.decrypt(created.private_key_enc) == private
    assert created.public_key == public
    assert existing.allowed_ip != created.allowed_ip
    other = service.create_instance(session, 'wg1', 51821, '10.78.0.1/24', crypto=crypto)
    assert service.add_peer(session, other.id, crypto=crypto).name == digest[:8]
    with pytest.raises(service_users.UserError, match='device name exists'):
        service.add_peer(session, instance.id, existing.name.lower(), crypto=crypto)
    assert service_users.rename_device(session, created.id, 'My-phone').name == 'My-phone'
    with pytest.raises(service_users.UserError, match='device name exists'):
        service_users.rename_device(session, created.id, existing.name.lower())


def test_hash_exhaustion_rolls_back_without_peer_or_event(session, crypto, monkeypatch):
    instance, _admin = setup_instance(session, crypto)
    private, public = service.generate_keypair()
    digest = hashlib.sha256(public.encode('ascii')).hexdigest()
    for length in range(8, 16):
        service.add_peer(session, instance.id, digest[:length], crypto=crypto)
    before = len(session.scalars(select(Event)).all())
    monkeypatch.setattr(service, 'generate_keypair', lambda: (private, public))
    with pytest.raises(service_users.UserError, match='automatic device name exhausted'):
        service.add_peer(session, instance.id, crypto=crypto)
    assert len(session.scalars(select(Peer)).all()) == 8
    assert len(session.scalars(select(Event)).all()) == before


def test_real_concurrent_allocation_serializes_hash_collisions(session, crypto, monkeypatch):
    instance, admin = setup_instance(session, crypto)
    ident, owner = instance.id, admin.username
    session.commit()
    private, public = service.generate_keypair()
    digest = hashlib.sha256(public.encode('ascii')).hexdigest()
    monkeypatch.setattr(service, 'generate_keypair', lambda: (private, public))
    factory = make_session_factory(session.get_bind())
    def create(_):
        with factory.begin() as s:
            peer = service.add_peer(s, ident, owner=owner, crypto=crypto)
            return peer.name, peer.allowed_ip
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(create, range(4)))
    assert {name for name, _ in results} == {digest[:n] for n in range(8, 12)}
    assert len({ip for _, ip in results}) == 4


def test_optional_names_api_access_limits_and_rename(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        instance, _admin = setup_instance(s, crypto)
        user = User(username='alice', role='user', config_limit=1, web_enabled=False)
        s.add(user)
        s.flush()
        ident = instance.id
    with TestClient(app) as client:
        path = '/v1/users/alice/devices'
        body = {'instance_id': ident}
        denied = client.post(path, headers=BEARER, json=body)
        assert denied.status_code == 403, denied.text
        assert denied.json()['detail']['error'] == 'instance_access_required'
        with sessions.begin() as s:
            service_users.grant_instance_access(s, 'alice', ident)
        result = client.post(path, headers=BEARER, json=body)
        assert result.status_code == 201, result.text
        peer = result.json()
        with sessions() as s:
            stored = s.get(Peer, peer['id'])
            assert stored.name == hashlib.sha256(stored.public_key.encode('ascii')).hexdigest()[:8]
            assert stored.owner == 'alice' and stored.user_id == user.id
        limited = client.post(path, headers=BEARER, json=body)
        assert limited.status_code == 403
        assert limited.json()['detail']['error'] == 'device_limit_reached'
        renamed = client.patch(f"/v1/devices/{peer['id']}", headers=BEARER, json={'name': 'Phone'})
        assert renamed.status_code == 200 and renamed.json()['name'] == 'Phone'
        direct = client.post(f'/v1/instances/{ident}/peers', headers=BEARER, json={})
        assert direct.status_code == 201, direct.text
        assert len(direct.json()['name']) == 8
        reserved = client.post(f'/v1/instances/{ident}/peers', headers=BEARER, json={'owner': service.PROBE_OWNER})
        assert reserved.status_code == 422
        with sessions.begin() as s:
            service_users.get_user(s, 'alice').status = 'disabled'
        disabled = client.post(path, headers=BEARER, json={**body, 'admin_bypass': True})
        assert disabled.status_code == 403
    engine.dispose()


def test_explicit_name_validation_and_bypass_does_not_grant_access(session, crypto):
    instance, _admin = setup_instance(session, crypto)
    user = User(username='alice', role='user', config_limit=0, web_enabled=False)
    session.add(user)
    session.flush()
    with pytest.raises(service_users.UserError, match='invalid device name'):
        service_users.create_device(session, 'alice', '', instance.id, crypto=crypto)
    with pytest.raises(service_users.UserError, match='does not have access'):
        service_users.create_device(session, 'alice', None, instance.id, crypto=crypto, admin_bypass=True)
    service_users.grant_instance_access(session, 'alice', instance.id)
    with pytest.raises(service_users.UserError, match='device limit reached'):
        service_users.create_device(session, 'alice', None, instance.id, crypto=crypto)
    peer = service_users.create_device(session, 'alice', 'Explicit_Name', instance.id, crypto=crypto, admin_bypass=True)
    assert peer.name == 'Explicit_Name' and peer.owner == 'alice'


@pytest.mark.asyncio
async def test_bot_router_through_real_http_api(tmp_path, crypto, monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace

    import httpx

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / 'bot' / 'src'))
    from wgoctopus_bot.api import OrchApi
    from wgoctopus_bot.router import Actor, ShowScreen, Toast, handle_callback, handle_input

    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        instance, _admin = setup_instance(s, crypto)
        s.add(User(username='alice', role='user', config_limit=1, web_enabled=False))
        s.flush()
        service_users.grant_instance_access(s, 'alice', instance.id)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url='http://test', headers=BEARER) as client:
        api = OrchApi('http://test', 'test-admin-token', client=client)
        actor = Actor('alice', 1, 'user', 'en')
        config = SimpleNamespace(bot_instance='wg0')
        result = await handle_callback('create:self', actor, api, config)
        assert isinstance(result, ShowScreen)
        peers = await api.devices('alice')
        assert len(peers) == 1 and peers[0]['name'] in result.screen.text
        assert len(peers[0]['name']) == 8 and peers[0]['owner'] == 'alice'
        limited = await handle_callback('create:self', actor, api, config)
        assert isinstance(limited, Toast) and 'limit' in limited.text.lower()
        renamed = await handle_input('rename', {'id': peers[0]['id']}, actor, api, 'My-phone', config)
        assert isinstance(renamed, ShowScreen) and 'My-phone' in renamed.screen.text
        denied = await handle_input('rename', {'id': peers[0]['id']},
                                    Actor('bob', 3, 'user', 'en'), api, 'Stolen', config)
        assert isinstance(denied, Toast) and denied.alert
        assert (await api.device(peers[0]['id']))['name'] == 'My-phone'
    engine.dispose()


def test_concurrent_user_device_creation_cannot_exceed_quota(session, crypto):
    instance, _admin = setup_instance(session, crypto)
    session.add(User(username='alice', role='user', config_limit=1, web_enabled=False))
    session.flush()
    service_users.grant_instance_access(session, 'alice', instance.id)
    ident = instance.id
    session.commit()
    factory = make_session_factory(session.get_bind())
    def create(_):
        try:
            with factory.begin() as s:
                service_users.create_device(s, 'alice', None, ident, crypto=crypto)
                return 'created'
        except service_users.UserError as exc:
            return exc.code
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(create, range(4)))
    assert results.count('created') == 1
    assert results.count('device_limit_reached') == 3
    assert len(session.scalars(select(Peer)).all()) == 1
