"""Exercise published placement state through the reviewed transaction boundary."""

import pytest

from test_reviewed_binding import Transport
from wgoctopus_orch import reviewed_apply, service
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
async def test_published_bind_is_reviewed_and_single_use(session, crypto):
    node = service.create_node(session, 'backend', '192.0.2.10', 'root', crypto=crypto,
                               addresses=['192.0.2.11'])
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    service.set_placement_bind(session, instance.id, node.id, '192.0.2.11', crypto)
    desired = current_state(session, node.id, crypto)
    assert desired['interfaces'][0]['bind_ip'] == '192.0.2.11'

    # The transport is a test double; the published state and review logic are real.
    transport = Transport(node)
    transport.receipt.node_key = node.id
    store = reviewed_apply.ReviewStore()
    ticket = await reviewed_apply.preview(session, node.id, 'alice', transport, crypto, store)
    assert transport.calls[0] == ('/v1/reviewed-plan', desired)
    result = await reviewed_apply.execute(session, node.id, 'alice', ticket['review_token'],
                                          ticket['plan_digest'], lambda node: transport, crypto, store)
    assert result == {'status': 'applied', 'revision': desired['revision']}
    assert transport.calls[1] == ('/v1/reviewed-execute', {'plan_id': ticket['plan']['plan_id']})
    with pytest.raises(reviewed_apply.ReviewRefused):
        await reviewed_apply.execute(session, node.id, 'alice', ticket['review_token'],
                                     ticket['plan_digest'], lambda node: transport, crypto, store)
