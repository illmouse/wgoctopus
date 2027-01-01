import pytest

from test_push_contract_issue38_new import Transport, node_state
from test_bind_ack_guard import setup_route
from wgoctopus_orch import service
from wgoctopus_orch.push import PushStatus, push_node
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
async def test_revision_only_old_state_allows_ordinary_put(session, crypto):
    node, desired = node_state(session, crypto)
    transport = Transport([(200, {'revision': desired['revision'] - 1}), (204, None)])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.OK
    assert transport.methods == ['GET', 'PUT']


@pytest.mark.asyncio
async def test_revision_only_agent_rejects_dangerous_put(session, crypto):
    node, desired = node_state(session, crypto)
    transport = Transport([(200, {'revision': 0}), (409, {'error': 'dangerous', 'reasons': ['bind_ip']})])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.BLOCKED_DANGEROUS
    assert result.reasons == ['bind_ip']
    assert transport.methods == ['GET', 'PUT']


@pytest.mark.asyncio
async def test_revision_only_known_legacy_bind_change_is_blocked(session, crypto):
    _, node, instance = setup_route(session, crypto)
    old = current_state(session, node.id, crypto)
    service.set_placement_bind(session, instance.id, node.id, '192.0.2.11', crypto)
    assert current_state(session, node.id, crypto)['revision'] > old['revision']
    transport = Transport([(200, {'revision': old['revision']})])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.BLOCKED_DANGEROUS
    assert transport.methods == ['GET']
