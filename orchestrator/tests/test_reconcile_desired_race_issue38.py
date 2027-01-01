import asyncio

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from test_verified_bind_ack import Transport, response, setup_node
from wgoctopus_orch import service
from wgoctopus_orch.config import Settings
from wgoctopus_orch.models import Instance, NodeObserved
from wgoctopus_orch.push import PushStatus
from wgoctopus_orch.reconciler import NodeState, Reconciler
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['get', 'put', 'stale'])
async def test_desired_changed_during_network_request_is_not_in_sync(session, crypto, phase):
    node, desired = setup_node(session, crypto)
    node_id = node.id
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    reached, resume = asyncio.Event(), asyncio.Event()
    old = dict(desired, revision=desired['revision'] - 1)
    replies = ([response(desired)] if phase == 'get' else
               [response(old), (204, {}) if phase == 'put' else
                (409, {'code': 'stale_revision', 'error': 'stale revision'}), response(desired)])

    class PausedTransport(Transport):
        async def request(self, method, path, **kwargs):
            if method == ('GET' if phase == 'get' else 'PUT'):
                reached.set()
                await resume.wait()
            return await super().request(method, path, **kwargs)

    reconciler = Reconciler(factory, lambda _: PausedTransport(replies),
                            Settings(scrape_enabled=False), crypto=crypto)
    task = asyncio.create_task(reconciler.reconcile_once([node_id]))
    await asyncio.wait_for(reached.wait(), 5)
    with factory() as other:
        other.scalar(select(Instance).where(Instance.name == 'wg0')).listen_port = 12001
        assert service.bump_revision(other, node_id, crypto, reason='race test')
        other.commit()
        new = current_state(other, node_id, crypto)
    resume.set()
    outcomes = await asyncio.wait_for(task, 5)
    assert new['revision'] > desired['revision']
    assert outcomes[node_id].status == PushStatus.RUNTIME_UNVERIFIED
    assert outcomes[node_id].error == 'desired revision changed during reconciliation'
    assert reconciler.status()[node_id].state != NodeState.IN_SYNC
    with factory() as check:
        assert check.get(NodeObserved, node_id).state != NodeState.IN_SYNC.value
