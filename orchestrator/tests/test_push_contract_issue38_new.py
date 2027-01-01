from contextlib import asynccontextmanager

import httpx
import pytest

from wgoctopus_orch import service
from wgoctopus_orch.models import NodeObserved
from wgoctopus_orch.push import PushStatus, push_node
from wgoctopus_orch.revision_history import current_state


class Transport:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.methods = []

    @asynccontextmanager
    async def open(self, node):
        yield self

    async def request(self, method, path, **kwargs):
        self.methods.append(method)
        reply = next(self.replies)
        if isinstance(reply, Exception):
            raise reply
        status, payload = reply
        return httpx.Response(status, json=payload, request=httpx.Request(method, 'http://agent' + path))


def node_state(session, crypto):
    node = service.create_node(session, 'node', '192.0.2.10', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    session.flush()
    return node, current_state(session, node.id, crypto)


@pytest.mark.asyncio
async def test_minimal_get_adopts_revision_and_rolls_back(session, crypto):
    node, desired = node_state(session, crypto)
    session.commit()
    transport = Transport([(200, {'revision': desired['revision']})])
    assert (await push_node(session, node.id, transport=transport, crypto=crypto)).status == PushStatus.OK
    assert session.get(NodeObserved, node.id).applied_revision == desired['revision']
    assert session.get(NodeObserved, node.id).bind_ack_revision == desired['revision']
    session.rollback()
    observed = session.get(NodeObserved, node.id)
    assert observed is None or observed.applied_revision is None


@pytest.mark.asyncio
async def test_successful_put_needs_no_readback(session, crypto):
    node, desired = node_state(session, crypto)
    old = dict(desired, revision=desired['revision'] - 1)
    transport = Transport([(200, {'revision': old['revision'], 'state': old}), (204, None)])
    assert (await push_node(session, node.id, transport=transport, crypto=crypto)).status == PushStatus.OK
    assert transport.methods == ['GET', 'PUT']
    observed = session.get(NodeObserved, node.id)
    assert observed.applied_revision == desired['revision']
    assert observed.bind_ack_revision == desired['revision']


@pytest.mark.asyncio
@pytest.mark.parametrize('delta,expected', [(0, PushStatus.OK), (1, PushStatus.REVISION_AHEAD), (-1, PushStatus.RUNTIME_UNVERIFIED)])
async def test_stale_put_checks_revision(session, crypto, delta, expected):
    node, desired = node_state(session, crypto)
    old = dict(desired, revision=desired['revision'] - 1)
    transport = Transport([(200, {'revision': old['revision'], 'state': old}),
                           (409, {'error': 'stale revision'}),
                           (200, {'revision': desired['revision'] + delta})])
    assert (await push_node(session, node.id, transport=transport, crypto=crypto)).status == expected
    assert transport.methods == ['GET', 'PUT', 'GET']


@pytest.mark.asyncio
async def test_initial_ahead_quarantines(session, crypto):
    node, desired = node_state(session, crypto)
    transport = Transport([(200, {'revision': desired['revision'] + 1})])
    assert (await push_node(session, node.id, transport=transport, crypto=crypto)).status == PushStatus.REVISION_AHEAD
    assert session.get(NodeObserved, node.id).quarantine_node_revision == desired['revision'] + 1
