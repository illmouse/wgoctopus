import copy

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker
from test_bind_ack_guard import setup_route
from test_verified_bind_ack import Transport, response, setup_node

from wgoctopus_orch.config import Settings
from wgoctopus_orch.models import Event, NodeObserved
from wgoctopus_orch.push import PushStatus, push_node
from wgoctopus_orch.reconciler import NodeState, Reconciler
from wgoctopus_orch.revision_history import current_state


class ScriptedTransport(Transport):
    def __init__(self, responses):
        super().__init__(responses)
        self.methods = []

    async def request(self, method, path, **kwargs):
        self.methods.append(method)
        return await super().request(method, path, **kwargs)


@pytest.mark.asyncio
@pytest.mark.parametrize('previous_ack', [False, True])
async def test_equal_revision_adopts_even_with_different_hop(session, crypto, previous_ack):
    hop, _, _ = setup_route(session, crypto)
    desired = current_state(session, hop.id, crypto)
    if previous_ack:
        assert (await push_node(session, hop.id, transport=Transport([response(desired)]),
                                crypto=crypto)).status == PushStatus.OK
    wrong = copy.deepcopy(desired)
    wrong['hop']['routes'][0]['backend_ip'] = '192.0.2.99'
    wrong['interfaces'] = None
    replies = ScriptedTransport([response(wrong), response(wrong)])
    for _ in range(2):
        outcome = await push_node(session, hop.id, transport=replies, crypto=crypto)
        assert outcome.status == (PushStatus.UP_TO_DATE if previous_ack or _ else PushStatus.OK)
    assert replies.methods == ['GET', 'GET']
    assert len(session.scalars(select(Event).where(Event.kind == 'push.ok')).all()) == 1
    correct = dict(desired, interfaces=None)
    outcome = await push_node(session, hop.id, transport=Transport([response(correct)]), crypto=crypto)
    assert outcome.status == PushStatus.UP_TO_DATE


@pytest.mark.asyncio
@pytest.mark.parametrize('case', ['ahead', 'equal', 'different', 'offline'])
async def test_stale_put_reobserves_without_retry(session, crypto, case):
    node, desired = setup_node(session, crypto)
    ident = node.id
    before = dict(desired, revision=desired['revision'] - 1)
    after = copy.deepcopy(desired)
    if case == 'ahead':
        after['revision'] += 1
    elif case == 'different':
        after['interfaces'][0]['snat_ip'] = '192.0.2.99'
    readback = (httpx.ConnectError('offline') if case == 'offline' else
                response(after, runtime_verified=case != 'ahead'))
    transport = ScriptedTransport([response(before), (409, {'error': 'stale revision'}), readback])
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    reconciler = Reconciler(factory, lambda _: transport, Settings(scrape_enabled=False), crypto=crypto)
    outcomes = await reconciler.reconcile_once([ident])
    assert outcomes[ident].status == {
        'ahead': PushStatus.REVISION_AHEAD, 'equal': PushStatus.OK,
        'different': PushStatus.OK, 'offline': PushStatus.RUNTIME_UNVERIFIED,
    }[case]
    assert transport.methods == ['GET', 'PUT', 'GET']
    session.expire_all()
    observed = session.get(NodeObserved, ident)
    assert observed.quarantine_node_revision == (after['revision'] if case == 'ahead' else None)
    assert observed.applied_revision == (desired['revision'] if case in ('equal', 'different') else None)
    if case == 'ahead':
        assert reconciler.status()[ident].state == NodeState.BLOCKED_REVISION_AHEAD
        event, = session.scalars(select(Event).where(Event.kind == 'reconcile.error')).all()
        assert event.data['node_revision'] == after['revision']
        restarted = Reconciler(factory, lambda _: pytest.fail('quarantined transport opened'),
                               Settings(scrape_enabled=False), crypto=crypto)
        assert (await restarted.reconcile_once([ident]))[ident].status == PushStatus.REVISION_AHEAD
