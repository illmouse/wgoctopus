from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from test_reviewed_binding import Session, Transport
from wgoctopus_orch import reviewed_apply, reviewed_routes
from wgoctopus_orch.transport import host_key_client


@pytest.mark.asyncio
async def test_failure_audit_redacts_secrets(monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_REVIEWED_EXECUTION', 'true')
    monkeypatch.setattr(reviewed_apply, 'current_state', lambda *args: {'revision': 4, 'interfaces': []})
    session = Session()
    transport = Transport(session.node)
    app = FastAPI()
    app.state.reconciler = SimpleNamespace(transport_factory=lambda node: transport, session_factory=session)
    reviewed_routes.register_reviewed_routes(app, lambda: 'alice', lambda: session, None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        transport.current = False
        assert (await client.post('/v1/nodes/1/dangerous-preview')).status_code == 409
        transport.current = True
        ticket = (await client.post('/v1/nodes/1/dangerous-preview')).json()
        assert (await client.post('/v1/nodes/1/dangerous-approval', json={'confirm': False})).status_code == 422
        body = {'confirm': True, 'review_token': ticket['review_token'], 'plan_digest': ticket['plan_digest']}
        transport.status = 503
        assert (await client.post('/v1/nodes/1/dangerous-approval', json=body)).status_code == 503
    kinds = [event.kind for event in session.events]
    assert 'reconcile.review_created' in kinds
    assert 'reconcile.review_execution_started' in kinds
    assert 'reconcile.review_execution_uncertain' in kinds
    assert sum(kind == 'reconcile.review_refused' for kind in kinds) == 2
    payload = str([event.data for event in session.events])
    assert ticket['review_token'] not in payload
    assert session.node.agent_token_enc not in payload


def test_host_key_acceptance_only_establishes_trust(tmp_path):
    class Key:
        def __init__(self, value):
            self.value = value

        def export_public_key(self):
            return f'ssh-ed25519 {self.value}'.encode()

        def get_fingerprint(self):
            return self.value

    node = SimpleNamespace(ssh_host='host', ssh_port=22)
    settings = SimpleNamespace(ssh_known_hosts=str(tmp_path / 'known_hosts'), ssh_tofu=True)
    store = reviewed_apply.ReviewStore()
    accepted = []
    verifier = host_key_client(node, settings, on_accept=accepted.append)()
    assert verifier.validate_host_public_key('host', 'host', 22, Key('first'))
    assert accepted == ['first']
    assert store._records == {}
    verifier = host_key_client(node, settings)()
    assert verifier.validate_host_public_key('host', 'host', 22, Key('first'))
    assert not verifier.validate_host_public_key('host', 'host', 22, Key('changed'))
    assert store._records == {}
    settings.ssh_tofu = False
    settings.ssh_known_hosts = str(tmp_path / 'unknown_hosts')
    assert not host_key_client(node, settings)().validate_host_public_key('host', 'host', 22, Key('first'))


@pytest.mark.asyncio
async def test_preview_exception_and_pre_execution_failure_are_audited(monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_REVIEWED_EXECUTION', 'true')
    monkeypatch.setattr(reviewed_apply, 'current_state', lambda *args: {'revision': 4, 'interfaces': []})
    session = Session()
    transport = Transport(session.node)
    app = FastAPI()
    def factory(node):
        return transport
    app.state.reconciler = SimpleNamespace(transport_factory=factory, session_factory=session)
    reviewed_routes.register_reviewed_routes(app, lambda: 'alice', lambda: session, None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        app.state.reconciler.transport_factory = lambda node: (_ for _ in ()).throw(RuntimeError('secret'))
        assert (await client.post('/v1/nodes/1/dangerous-preview')).status_code == 503
        app.state.reconciler.transport_factory = factory
        ticket = (await client.post('/v1/nodes/1/dangerous-preview')).json()
        app.state.reconciler.transport_factory = lambda node: (_ for _ in ()).throw(RuntimeError('secret'))
        body = {'confirm': True, 'review_token': ticket['review_token'], 'plan_digest': ticket['plan_digest']}
        response = await client.post('/v1/nodes/1/dangerous-approval', json=body)
        assert response.status_code == 409
    assert [event.data.get('code') for event in session.events if event.kind == 'reconcile.review_refused'] == ['preview_unavailable', 'review_stale']
    assert not any(event.kind == 'reconcile.review_execution_uncertain' for event in session.events)
    assert 'secret' not in str([event.data for event in session.events])
