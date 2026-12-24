import asyncssh
import pytest
from fastapi.testclient import TestClient
from test_smoke import PW, build, csrf_of, login

from wgoctopus_orch import node_identity, service, webauth
from wgoctopus_orch.models import NodeIdentity


@pytest.fixture
def setup_ui(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, 'admin', PW, 'admin')
        webauth.create_account(s, 'viewer', PW, 'viewer')
        node = service.create_node(s, 'testnode', '192.0.2.1', 'root', crypto=crypto,
                                   agent_token='test-token')
        ident = node.id
    with TestClient(app, follow_redirects=False) as client:
        yield client, sessions, ident
    engine.dispose()


def test_forms_and_probe(setup_ui, monkeypatch):
    client, _sessions, ident = setup_ui
    calls = []
    key = asyncssh.generate_private_key('ssh-ed25519')

    async def probe(factory, node_id):
        calls.append(node_id)
        with factory.begin() as s:
            node_identity.record_observation(s, node_id, '192.0.2.1', 22, key.export_public_key(), 0)
        return {}

    monkeypatch.setattr(node_identity, 'probe', probe)
    assert login(client).status_code == 200
    page = client.get(f'/ui/nodes/{ident}')
    assert '/identity/probe' in page.text and '/identity/confirm' not in page.text
    assert 'does not trust it' in page.text and calls == []
    url = f'/ui/nodes/{ident}/identity/probe'
    assert client.post(url).status_code == 403
    assert calls == []
    assert client.post(url, headers=csrf_of(client)).status_code == 303
    assert calls == [ident]
    page = client.get(f'/ui/nodes/{ident}')
    assert '/identity/confirm' in page.text
    assert f'value="{key.get_fingerprint()}"' in page.text
    assert 'name="revision" value="1"' in page.text
    assert '<p>SSH identity revision: <code>1</code></p>' in page.text
    assert 'name="verified" required' in page.text
    assert 'does not override configuration safety checks' in page.text


def test_confirm_exact_snapshot_and_stale(setup_ui, monkeypatch):
    client, sessions, ident = setup_ui
    key = asyncssh.generate_private_key('ssh-ed25519')
    with sessions.begin() as s:
        node_identity.record_observation(s, ident, '192.0.2.1', 22, key.export_public_key(), 0)
    calls = []
    original = node_identity.confirm

    def confirm(session, node_id, revision, fingerprint, actor):
        calls.append((node_id, revision, fingerprint, actor))
        return original(session, node_id, revision, fingerprint, actor)

    monkeypatch.setattr(node_identity, 'confirm', confirm)
    assert login(client).status_code == 200
    url = f'/ui/nodes/{ident}/identity/confirm'
    data = {'revision': '1', 'candidate_fingerprint': key.get_fingerprint()}
    assert client.post(url, data=data, headers=csrf_of(client)).status_code == 422
    assert calls == []
    data['verified'] = 'on'
    assert client.post(url, data=data).status_code == 403
    assert client.post(url, data=data, headers=csrf_of(client)).status_code == 303
    assert calls == [(ident, 1, key.get_fingerprint(), 'admin')]
    response = client.post(url, data=data, headers=csrf_of(client))
    assert response.status_code == 409
    assert 'Reload the node page' in response.text and 'verify the fingerprint again' in response.text
    assert len(calls) == 2
    with sessions() as s:
        assert s.get(NodeIdentity, ident).revision == 2


def test_viewer_cannot_use_identity_forms(setup_ui, monkeypatch):
    client, sessions, ident = setup_ui
    key = asyncssh.generate_private_key('ssh-ed25519')
    with sessions.begin() as s:
        node_identity.record_observation(s, ident, '192.0.2.1', 22, key.export_public_key(), 0)
    assert login(client, 'viewer').status_code == 200
    page = client.get(f'/ui/nodes/{ident}')
    assert '/identity/probe' not in page.text and '/identity/confirm' not in page.text
    for action in ('probe', 'confirm'):
        assert client.post(f'/ui/nodes/{ident}/identity/{action}', headers=csrf_of(client)).status_code == 403


def test_trusted_identity_distinguishes_last_failed_attempt():
    from wgoctopus_orch.webui import node_status_labels

    node = {
        'connection': 'online',
        'identity_status': {'trusted': True},
        'reconciler': {'state': 'UNREACHABLE',
                       'last_outcome_detail': {'code': 'identity_mismatch'}},
    }
    labels = node_status_labels(node)
    assert labels['connection'] == 'SSH recheck pending'
    assert labels['connection_key'] == 'unknown'
    assert 'Last attempt:' in labels['config']
    assert 'awaiting a new reconciliation result' in labels['config']
    node['reconciler']['last_outcome_detail'] = {'code': None}
    node['observed'] = {'last_error': 'agent unreachable'}
    labels = node_status_labels(node)
    assert 'agent unreachable' in labels['config']
    assert 'awaiting a new reconciliation result' not in labels['config']


@pytest.mark.parametrize(('error', 'expected'), [
    (ConnectionRefusedError('secret'), 'SSH connection refused'),
    (TimeoutError('secret'), 'SSH connection timed out'),
])
def test_probe_connection_error_and_retry(setup_ui, monkeypatch, error, expected):
    client, _sessions, ident = setup_ui
    key = asyncssh.generate_private_key('ssh-ed25519')

    async def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(asyncssh, 'get_server_host_key', fail)
    assert login(client).status_code == 200
    url = f'/ui/nodes/{ident}/identity/probe'
    response = client.post(url, headers=csrf_of(client))
    assert response.status_code == 422
    assert expected in response.text
    assert 'secret' not in response.text

    async def succeed(*args, **kwargs):
        return key

    monkeypatch.setattr(asyncssh, 'get_server_host_key', succeed)
    assert client.post(url, headers=csrf_of(client)).status_code == 303
    assert key.get_fingerprint() in client.get(f'/ui/nodes/{ident}').text
