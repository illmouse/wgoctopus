import re

import pytest
from sqlalchemy import select
from test_smoke import login
from test_smoke import ui as ui_fixture

from wgoctopus_orch import service, webauth
from wgoctopus_orch.keys import generate_keypair
from wgoctopus_orch.models import Event, Instance, Peer, Placement

ui = ui_fixture


@pytest.fixture
def config():
    private, _ = generate_keypair()
    _, public = generate_keypair()
    psk, _ = generate_keypair()
    text = f"[Interface]\nPrivateKey = {private}\nAddress = 10.77.0.1/24\nListenPort = 51988\nMTU = 1400\nDNS = 1.1.1.1\n[Peer]\nPublicKey = {public}\nPresharedKey = {psk}\nAllowedIPs = 10.77.0.2/32\n"
    return text, private, public, psk


def csrf(client):
    page = client.get('/ui/instances/new')
    assert page.status_code == 200
    form = page.text.split('action="/ui/instances/import"', 1)[1]
    return re.search(r'name="_csrf" value="([^"]+)', form).group(1)


def upload(client, text, token, name='imported'):
    return client.post('/ui/instances/import', data={'_csrf': token, 'name': name},
                       files={'file': ('server.conf', text, 'text/plain')})


def snapshot(sessions):
    with sessions() as session:
        return {model.__name__: [tuple(row) for row in session.execute(select(model.__table__)).all()]
                for model in (Instance, Peer, Event)}


def test_success_browser_form(ui, crypto, config):
    client, sessions = ui
    text, private, public, psk = config
    login(client)
    response = upload(client, text, csrf(client))
    assert response.status_code == 201, response.text
    assert 'PEER_NO_PRIVATE_KEY' in response.text
    with sessions() as session:
        instance = session.scalar(select(Instance).where(Instance.name == 'imported'))
        peer = session.scalar(select(Peer).where(Peer.instance_id == instance.id))
        assert crypto.decrypt(instance.private_key_enc) == private
        assert peer.public_key == public
        assert crypto.decrypt(peer.preshared_key_enc) == psk
        assert not peer.private_key_enc
        assert instance.listen_port == 51988 and instance.mtu == 1400
        assert not session.scalars(select(Placement)).all()


@pytest.mark.parametrize(('replacement', 'code'), [
    ('AllowedIPs = 10.77.0.2/32, 10.77.0.3/32', 'UNSUPPORTED_PEER_ALLOWED_IPS'),
    ('AllowedIPs = 10.77.0.0/24', 'UNSUPPORTED_PEER_ALLOWED_IPS'),
    ('AllowedIPs = 10.77.0.2/32\nUnknownSecret = sensitive-token', 'UNSUPPORTED_SERVER_PARAMETER'),
    ('AllowedIPs = 10.77.0.2/32\nAllowedIPs = 10.77.0.3/32', 'DUPLICATE_PARAMETER'),
])
def test_rejected_input_is_redacted(ui, config, replacement, code):
    client, sessions = ui
    text, private, public, psk = config
    login(client)
    before = snapshot(sessions)
    response = upload(client, text.replace('AllowedIPs = 10.77.0.2/32', replacement), csrf(client))
    assert response.status_code == 422
    assert code in response.text
    assert all(value not in response.text for value in (private, public, psk, 'sensitive-token'))
    assert snapshot(sessions) == before


def test_invalid_peer_key_reports_field(ui, config):
    client, sessions = ui
    text, _, public, _ = config
    login(client)
    before = snapshot(sessions)
    response = upload(client, text.replace(public, 'secret-invalid-key'), csrf(client))
    assert response.status_code == 422
    assert 'PEER_PUBLIC_KEY_INVALID' in response.text and 'peers[0].public_key' in response.text
    assert 'secret-invalid-key' not in response.text
    assert snapshot(sessions) == before


def test_rollback_after_instance_creation(ui, config, monkeypatch):
    client, sessions = ui
    login(client)
    token = csrf(client)
    before = snapshot(sessions)
    def fail(*args, **kwargs):
        raise ValueError('injected')
    monkeypatch.setattr(service, 'import_peer', fail)
    assert upload(client, config[0], token).status_code == 422
    assert snapshot(sessions) == before


@pytest.mark.parametrize('role', ['viewer', 'user'])
def test_roles_denied(ui, config, role):
    client, sessions = ui
    with sessions.begin() as session:
        webauth.create_account(session, 'roleuser', 'long-enough-password', role)
    login(client, 'roleuser')
    before = snapshot(sessions)
    assert upload(client, config[0], 'bad').status_code == 403
    assert snapshot(sessions) == before


def test_csrf_and_duplicate(ui, config):
    client, sessions = ui
    login(client)
    token = csrf(client)
    before = snapshot(sessions)
    assert upload(client, config[0], 'bad').status_code == 403
    assert snapshot(sessions) == before
    assert upload(client, config[0], token).status_code == 201
    before = snapshot(sessions)
    assert upload(client, config[0], token).status_code == 422
    assert snapshot(sessions) == before
