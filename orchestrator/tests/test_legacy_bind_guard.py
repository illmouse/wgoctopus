import copy

import pytest

from test_verified_bind_ack import Transport, response
from wgoctopus_orch import service
from wgoctopus_orch.push import PushStatus, push_node
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
@pytest.mark.parametrize('mode', ['push', 'pull', 'auto'])
@pytest.mark.parametrize('old_bind,new_bind,remove', [
    (None, '192.0.2.11', False),
    ('192.0.2.12', '192.0.2.11', False),
    ('192.0.2.11', None, False),
    ('192.0.2.11', None, True),
])
async def test_legacy_put_blocks_bind_transitions(session, crypto, mode, old_bind, new_bind, remove):
    node = service.create_node(session, 'node', '192.0.2.10', 'root', mgmt_mode=mode,
                               addresses=['192.0.2.11'], crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, bind_ip=new_bind, crypto=crypto)
    desired = current_state(session, node.id, crypto)
    if remove:
        from wgoctopus_orch.models import Placement
        from sqlalchemy import select
        from wgoctopus_orch.service import bump_revision
        session.delete(session.scalar(select(Placement).where(Placement.node_id == node.id)))
        session.flush()
        bump_revision(session, node.id, crypto)
        desired = current_state(session, node.id, crypto)
    old = copy.deepcopy(desired)
    old['revision'] = desired['revision'] - 1
    old['interfaces'] = [{'name': 'wg0', 'bind_ip': old_bind}] if old_bind else []
    transport = Transport([response(old)])
    result = await push_node(session, node.id, transport=transport, allow_dangerous=True, crypto=crypto)
    assert result.status == PushStatus.BLOCKED_DANGEROUS


@pytest.mark.asyncio
@pytest.mark.parametrize('bad_state', [{}, {'revision': 0}, {'revision': 0, 'interfaces': [{}]},
                                       {'revision': 0, 'interfaces': [{'name': 'wg0', 'bind_ip': 3}]}])
async def test_unknown_remote_bindings_defer_to_agent(session, crypto, bad_state):
    node = service.create_node(session, 'node', '192.0.2.10', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    transport = Transport([(200, {'revision': 0, 'state': bad_state}), (409, {'error': 'dangerous', 'reasons': ['bind_ip']})])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.BLOCKED_DANGEROUS
    assert [call[0] for call in transport.calls] == ['GET', 'PUT']
    assert transport.calls[1][2]['params'] is None


@pytest.mark.asyncio
async def test_old_agent_unbound_reconciliation_still_puts(session, crypto):
    node = service.create_node(session, 'node', '192.0.2.10', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    desired = current_state(session, node.id, crypto)
    old = {'revision': 0, 'interfaces': None}
    result = await push_node(session, node.id, transport=Transport([response(old), (204, None), response(desired)]), crypto=crypto)
    assert result.status == PushStatus.OK
