from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

from test_reviewed_binding import Session, Transport
from wgoctopus_orch import reviewed_apply, reviewed_routes


@pytest.mark.asyncio
@pytest.mark.parametrize('status,code', [(204, None), (409, 'review_stale'), (503, 'execution_uncertain')])
async def test_reviewed_http_execution_and_replay(monkeypatch, status, code):
    monkeypatch.setenv('WGOCTOPUS_REVIEWED_EXECUTION', 'true')
    monkeypatch.setattr(reviewed_apply, 'current_state', lambda session, node_id, crypto: {'revision': 4, 'interfaces': []})
    session = Session()
    transport = Transport(session.node)
    transport.status = status
    app = FastAPI()
    app.state.reconciler = SimpleNamespace(transport_factory=lambda node: transport, session_factory=session)
    reviewed_routes.register_reviewed_routes(app, lambda: 'alice', lambda: session, None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        preview = await client.post('/v1/nodes/1/dangerous-preview')
        assert preview.status_code == 200
        assert preview.headers['cache-control'] == 'no-store'
        ticket = preview.json()
        body = {'review_token': ticket['review_token'], 'plan_digest': ticket['plan_digest'], 'confirm': True}
        response = await client.post('/v1/nodes/1/dangerous-approval', json=body)
        assert response.status_code == (200 if status == 204 else status)
        if code:
            assert response.json()['detail'] == {'code': code, 'retry': False}
        else:
            assert response.json() == {'status': 'applied', 'revision': 4}
        replay = await client.post('/v1/nodes/1/dangerous-approval', json=body)
        assert replay.status_code == 409
        assert replay.json()['detail'] == {'code': 'review_stale', 'retry': False}
    assert [path for path, _ in transport.calls] == ['/v1/reviewed-plan', '/v1/reviewed-execute']
    assert any(event.kind == 'reconcile.review_execution_uncertain' for event in session.events) == (status == 503)
    assert any(event.kind == 'reconcile.review_execution_completed' for event in session.events) == (status == 204)
    assert ticket['review_token'] not in str([event.data for event in session.events])
    assert session.node.agent_token_enc not in str([event.data for event in session.events])
