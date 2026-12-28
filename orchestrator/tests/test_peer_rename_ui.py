import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_smoke import PW, build, login

from wgoctopus_orch import service, service_users, webauth
from wgoctopus_orch.models import Event, Peer, User


@pytest.fixture
def setup_rename(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        for name, role in [('admin', 'admin'), ('alice', 'user'), ('bob', 'user'), ('viewer', 'viewer')]:
            webauth.create_account(s, name, PW, role)
        instance = service.create_instance(s, 'wg0', 51820, '10.77.0.1/24', crypto=crypto)
        for username in ('alice', 'bob'):
            service_users.grant_instance_access(s, username, instance.id)
        peer = service.add_peer(s, instance.id, 'Before', owner='alice', crypto=crypto)
        service.add_peer(s, instance.id, 'Existing', owner='bob', crypto=crypto)
        peer_id = peer.id
    with TestClient(app, follow_redirects=False) as client:
        yield client, sessions, peer_id, app
    engine.dispose()


def hidden_token(client, peer_id):
    page = client.get(f'/ui/peers/{peer_id}')
    assert page.status_code == 200
    return re.search(r'name="_csrf" value="([^"]+)"', page.text).group(1)


def state(sessions, peer_id):
    with sessions() as s:
        peer = s.get(Peer, peer_id)
        events = [(e.kind, e.subject, e.data) for e in s.scalars(select(Event).where(Event.kind == 'web.peer_rename').order_by(Event.id))]
        return peer.name, peer.public_key, peer.allowed_ip, peer.enabled, events


@pytest.mark.parametrize('username', ['admin', 'alice'])
def test_plain_form_rename(setup_rename, username):
    client, sessions, peer_id, app = setup_rename
    assert login(client, username).status_code == 200
    token = hidden_token(client, peer_id)
    before = state(sessions, peer_id)
    kicks = list(app.state.reconciler.kicks)
    response = client.post(f'/ui/peers/{peer_id}/rename', data={'_csrf': token, 'name': ' After '})
    assert response.status_code == 303
    assert response.headers['location'] == f'/ui/peers/{peer_id}'
    after = state(sessions, peer_id)
    assert after[:4] == ('After', *before[1:4])
    assert after[4] == before[4] + [('web.peer_rename', username, {'peer_id': peer_id})]
    assert app.state.reconciler.kicks == kicks


def test_csrf_and_validation(setup_rename):
    client, sessions, peer_id, app = setup_rename
    assert login(client).status_code == 200
    token = hidden_token(client, peer_id)
    # A second browser shares the running app, not a second app lifespan.
    other = TestClient(app, follow_redirects=False)
    try:
        assert login(other).status_code == 200
        other_token = hidden_token(other, peer_id)
    finally:
        other.close()
    assert other_token != token
    before = state(sessions, peer_id)
    kicks = list(app.state.reconciler.kicks)
    url = f'/ui/peers/{peer_id}/rename'
    for data, headers, expected in [
        ({'name': 'After'}, {}, 403),
        ({'name': 'After', '_csrf': 'wrong'}, {}, 403),
        ({'name': 'After', '_csrf': other_token}, {}, 403),
        ({'name': 'After', '_csrf': token}, {'X-CSRF-Token': 'wrong'}, 403),
        ({'name': 'invalid name', '_csrf': token}, {}, 400),
        ({'name': 'existing', '_csrf': token}, {}, 409),
    ]:
        assert client.post(url, data=data, headers=headers).status_code == expected
        assert state(sessions, peer_id) == before
    assert client.post(f'/ui/peers/{peer_id}/enabled?value=false', data={'_csrf': token}).status_code == 403
    assert state(sessions, peer_id) == before
    response = client.post(url, data={'name': 'Header'}, headers={'X-CSRF-Token': token})
    assert response.status_code == 303
    assert response.headers['location'] == f'/ui/peers/{peer_id}'
    assert state(sessions, peer_id)[0] == 'Header'
    assert app.state.reconciler.kicks == kicks


def test_authorization_and_disabled_session(setup_rename):
    client, sessions, peer_id, app = setup_rename
    url = f'/ui/peers/{peer_id}/rename'
    before = state(sessions, peer_id)
    kicks = list(app.state.reconciler.kicks)
    assert client.post(url, data={'name': 'After'}).status_code == 401
    response = login(client, 'bob')
    assert response.status_code == 200
    token = response.json()['csrf_token']
    assert client.post(url, data={'name': 'After', '_csrf': token}).status_code == 404
    response = login(client, 'viewer')
    assert response.status_code == 200
    token = response.json()['csrf_token']
    assert client.post(url, data={'name': 'After', '_csrf': token}).status_code == 403
    assert login(client, 'alice').status_code == 200
    token = hidden_token(client, peer_id)
    with sessions.begin() as s:
        s.scalar(select(User).where(User.username == 'alice')).web_enabled = False
    assert client.post(url, data={'name': 'After', '_csrf': token}).status_code == 401
    assert state(sessions, peer_id) == before
    assert app.state.reconciler.kicks == kicks


def test_invalid_utf8_rename_body(setup_rename):
    client, sessions, peer_id, app = setup_rename
    assert login(client).status_code == 200
    token = hidden_token(client, peer_id)
    before = state(sessions, peer_id)
    kicks = list(app.state.reconciler.kicks)
    response = client.post(
        f"/ui/peers/{peer_id}/rename",
        content=b"name=After&invalid=" + bytes([255]),
        headers={"Content-Type": "application/x-www-form-urlencoded", "X-CSRF-Token": token},
    )
    assert response.status_code == 400
    assert state(sessions, peer_id) == before
    assert app.state.reconciler.kicks == kicks
