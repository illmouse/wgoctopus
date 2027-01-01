from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from test_reviewed_binding import Session, Transport
from wgoctopus_orch import reviewed_apply, reviewed_routes


@pytest.mark.asyncio
@pytest.mark.parametrize('confirmation', [False, None, 1, 'true'])
async def test_unconfirmed_approval_does_not_open_ssh(monkeypatch, confirmation):
    monkeypatch.setenv('WGOCTOPUS_REVIEWED_EXECUTION', 'true')
    monkeypatch.setattr(reviewed_apply, 'current_state', lambda *args: {'revision': 4, 'interfaces': []})
    session = Session()
    transport = Transport(session.node)
    app = FastAPI()
    app.state.reconciler = SimpleNamespace(transport_factory=lambda node: transport, session_factory=session)
    reviewed_routes.register_reviewed_routes(app, lambda: 'alice', lambda: session, None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        ticket = (await client.post('/v1/nodes/1/dangerous-preview')).json()
        assert transport.opens == 1
        response = await client.post('/v1/nodes/1/dangerous-approval', json={
            'review_token': ticket['review_token'], 'plan_digest': ticket['plan_digest'],
            'confirm': confirmation,
        })
        assert response.status_code == 422
        assert transport.opens == 1
        assert [path for path, _ in transport.calls] == ['/v1/reviewed-plan']
