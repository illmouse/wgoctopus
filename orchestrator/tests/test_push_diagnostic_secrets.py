import copy

import pytest
from sqlalchemy import select

from test_verified_bind_ack import Transport, response, setup_node
from wgoctopus_orch.agent_client import AgentClient, ErrorKind, PutResult
from wgoctopus_orch.models import Event, Node, NodeObserved, NodeRevisionHistory
from wgoctopus_orch.push import push_node


@pytest.mark.asyncio
async def test_push_masks_diagnostic_without_changing_credentials(session, crypto, monkeypatch):
    node, desired = setup_node(session, crypto)
    token = str(crypto.decrypt(node.agent_token_enc))
    private_key = desired['interfaces'][0]['private_key']
    encrypted_token = node.agent_token_enc
    history = session.scalar(select(NodeRevisionHistory).where(
        NodeRevisionHistory.node_id == node.id,
        NodeRevisionHistory.revision == desired['revision'],
    ))
    encrypted_state = history.encrypted_state
    message = f'apply failed: {token} and {private_key}'

    async def failed_put(self, state, **kwargs):
        assert state == desired
        return PutResult(False, 500, error_kind=ErrorKind.OTHER, message=message)

    monkeypatch.setattr(AgentClient, 'put_state', failed_put)
    old = copy.deepcopy(desired)
    old['revision'] = 0
    outcome = await push_node(session, node.id, transport=Transport([response(old)]), crypto=crypto)
    assert outcome.error == 'apply failed: *** and ***'
    session.commit()
    session.expire_all()
    assert session.get(NodeObserved, node.id).last_error == 'apply failed: *** and ***'
    assert session.get(Node, node.id).agent_token_enc == encrypted_token
    assert session.get(NodeRevisionHistory, history.id).encrypted_state == encrypted_state
    event = session.scalars(select(Event).where(Event.kind == 'push.failed')).all()[-1]
    assert event.data == {'error_kind': 'other'}


@pytest.mark.asyncio
@pytest.mark.parametrize('message, expected', [
    ('apply failed: interface wg0 is unavailable', 'apply failed: interface wg0 is unavailable'),
    (None, 'agent request failed'),
])
async def test_push_preserves_safe_diagnostic(session, crypto, monkeypatch, message, expected):
    node, desired = setup_node(session, crypto)

    async def failed_put(self, state, **kwargs):
        return PutResult(False, 500, error_kind=ErrorKind.OTHER, message=message)

    monkeypatch.setattr(AgentClient, 'put_state', failed_put)
    old = copy.deepcopy(desired)
    old['revision'] = 0
    outcome = await push_node(session, node.id, transport=Transport([response(old)]), crypto=crypto)
    assert outcome.error == expected
    assert session.get(NodeObserved, node.id).last_error == expected
