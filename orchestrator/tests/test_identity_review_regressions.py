import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_smoke import BEARER, build
from test_ssh_pool_identity import setup_pool as pool_fixture  # noqa: F401

from wgoctopus_orch import service
from wgoctopus_orch.models import Event
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.ssh_identity import IDENTITY_MESSAGES, IdentityFailure
from wgoctopus_orch.ssh_pool import SshBackoffError


def test_real_pool_backoff_preserves_identity_cause_and_clears_it(pool_fixture, monkeypatch):  # noqa: F811
    _, node, pool, _, connect, _ = pool_fixture
    now = [100.0]
    pool.clock = lambda: now[0]
    pool.backoff_min = 10
    pool.random_fn = lambda: 0.5
    dial = AsyncMock(side_effect=IdentityFailure('identity_changed'))
    monkeypatch.setattr(pool, '_dial', dial)

    async def run():
        with pytest.raises(IdentityFailure) as first:
            await pool.acquire(node)
        assert first.value.code == 'identity_changed'
        with pytest.raises(SshBackoffError) as second:
            await pool.acquire(node)
        assert second.value.code == 'identity_changed'
        assert dial.await_count == 1
        now[0] += 11
        dial.side_effect = OSError('secret')
        with pytest.raises(OSError):
            await pool.acquire(node)
        with pytest.raises(SshBackoffError) as third:
            await pool.acquire(node)
        assert third.value.code is None
        connect.assert_not_awaited()

    asyncio.run(run())


def test_api_identity_detail_restart_and_dangerous_refusal(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as session:
        node = service.create_node(session, 'review-node', '192.0.2.1', 'root',
                                   crypto=crypto, agent_token='secret-token')
        ident = node.id
    settings = SimpleNamespace(reconcile_max_backoff=300, reconcile_blocked_recheck=60)

    def transport(_node):
        raise IdentityFailure('identity_mismatch')

    reconciler = Reconciler(sessions, transport, settings)
    outcome = asyncio.run(reconciler._one(ident))
    assert outcome.code == 'identity_mismatch'
    restarted = Reconciler(sessions, transport, settings)
    restarted._one = AsyncMock()
    with TestClient(app) as client:
        app.state.reconciler = restarted
        response = client.get(f'/v1/nodes/{ident}', headers=BEARER)
        assert response.status_code == 200
        assert response.json()['reconciler']['last_outcome_detail'] == {
            'code': 'identity_mismatch', 'message': IDENTITY_MESSAGES['identity_mismatch']}
        assert 'secret-token' not in response.text
        response = client.post(f'/v1/nodes/{ident}/apply-dangerous', headers=BEARER,
                               json={'confirm': True})
        assert response.status_code == 409
        assert response.json()['detail']['code'] == 'preview_unavailable'
        assert 'secret-token' not in response.text
        app.state.reconciler._one.assert_not_awaited()
    with sessions() as session:
        events = session.scalars(select(Event).where(Event.subject == str(ident))).all()
        refused = [event for event in events if event.kind == 'reconcile.dangerous_override_refused']
        assert len(refused) == 1 and refused[0].data == {'code': 'preview_unavailable'}
        assert not any(event.kind == 'reconcile.dangerous_override' for event in events)
    engine.dispose()
