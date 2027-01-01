import copy
from contextlib import asynccontextmanager

import httpx
import pytest
from sqlalchemy import delete, select

from wgoctopus_orch import service
from wgoctopus_orch.models import NodeObserved, NodeRevisionHistory
from wgoctopus_orch.push import PushStatus, push_node
from wgoctopus_orch.revision_history import current_state


class Transport:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    @asynccontextmanager
    async def open(self, node):
        yield self

    async def request(self, method, path, **kwargs):
        self.calls.append((method, path, kwargs))
        result = next(self.responses)
        if isinstance(result, Exception):
            raise result
        status, payload = result
        return httpx.Response(status, json=payload, request=httpx.Request(method, 'http://agent' + path))


def response(state, checksum='agent-checksum', *, runtime_verified=True):
    return (200, {'revision': state['revision'], 'checksum': checksum, 'state': state,
                  'runtime_verified': runtime_verified})


def setup_node(session, crypto):
    node = service.create_node(session, 'backend', '192.0.2.10', 'root', addresses=['192.0.2.11'], crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, bind_ip='192.0.2.11', crypto=crypto)
    session.flush()
    return node, current_state(session, node.id, crypto)


def assert_ack(session, node, desired, checksum='agent-checksum'):
    session.flush()
    observed = session.get(NodeObserved, node.id)
    history = session.get(NodeRevisionHistory, observed.bind_ack_history_id)
    assert observed.applied_revision == desired['revision']
    assert observed.bind_ack_revision == desired['revision'] == history.revision
    assert observed.bind_ack_history_checksum == history.checksum
    assert observed.bind_ack_agent_checksum == checksum
    interface = desired['interfaces'][0]
    assert observed.bind_ack_map == {interface['name']: {
        'bind_ip': interface.get('bind_ip') or None, 'listen_port': interface['listen_port']}}


@pytest.mark.asyncio
async def test_equal_revision_with_redacted_state_records_snapshot(session, crypto):
    node, desired = setup_node(session, crypto)
    applied = copy.deepcopy(desired)
    applied['interfaces'][0].pop('private_key', None)
    transport = Transport([response(applied)])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.OK
    assert [call[0] for call in transport.calls] == ['GET']
    assert_ack(session, node, desired)


@pytest.mark.asyncio
@pytest.mark.parametrize('mismatch', ['revision', 'name', 'bind_ip', 'listen_port', 'missing_history'])
async def test_equal_revision_uses_saved_snapshot_not_reported_content(session, crypto, mismatch):
    node, desired = setup_node(session, crypto)
    applied = copy.deepcopy(desired)
    if mismatch == 'revision':
        applied['revision'] -= 1
    elif mismatch == 'missing_history':
        session.execute(delete(NodeRevisionHistory).where(NodeRevisionHistory.node_id == node.id))
    else:
        applied['interfaces'][0][mismatch] = {'name': 'other', 'bind_ip': '192.0.2.12', 'listen_port': 12001}[mismatch]
    reply = response(applied)
    reply[1]['revision'] = desired['revision']
    transport = Transport([reply])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.OK
    assert [call[0] for call in transport.calls] == ['GET']
    if mismatch == 'missing_history':
        observed = session.get(NodeObserved, node.id)
        assert observed.applied_revision == desired['revision']
        assert observed.bind_ack_revision is None
        assert observed.bind_ack_history_id is None
        assert observed.bind_ack_map is None
    else:
        assert_ack(session, node, desired)


@pytest.mark.asyncio
@pytest.mark.parametrize('evidence', [False, None, 1, 'true', [], {}])
@pytest.mark.parametrize('cleared', [False, True])
async def test_equal_revision_ignores_runtime_evidence(session, crypto, evidence, cleared):
    node, desired = setup_node(session, crypto)
    if cleared:
        instance = session.scalar(select(service.Instance).where(service.Instance.name == 'wg0'))
        service.set_placement_bind(session, instance.id, node.id, None, crypto)
        desired = current_state(session, node.id, crypto)
    result = await push_node(session, node.id, transport=Transport([response(desired)]), crypto=crypto)
    assert result.status == PushStatus.OK
    session.commit()
    assert_ack(session, node, desired)
    reply = response(desired, checksum='different-checksum', runtime_verified=evidence)
    if evidence is None:
        del reply[1]['runtime_verified']
    transport = Transport([reply])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.UP_TO_DATE
    assert [call[0] for call in transport.calls] == ['GET']
    session.commit()
    session.expire_all()
    assert_ack(session, node, desired, 'different-checksum')


@pytest.mark.asyncio
async def test_legacy_delivery_without_runtime_evidence(session, crypto):
    node = service.create_node(session, 'legacy', '192.0.2.10', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    desired = current_state(session, node.id, crypto)
    old = response({'revision': 0, 'interfaces': []})
    del old[1]['runtime_verified']
    transport = Transport([old, (204, None)])
    outcome = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert outcome.status == PushStatus.OK
    assert [call[0] for call in transport.calls] == ['GET', 'PUT']
    assert transport.calls[1][2]['json'] == desired
    assert_ack(session, node, desired, None)


@pytest.mark.asyncio
async def test_successful_put_never_fetches_again(session, crypto):
    node, desired = setup_node(session, crypto)
    old = copy.deepcopy(desired)
    old['revision'] = 0
    transport = Transport([response(old), (204, None)])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.OK
    assert [call[0] for call in transport.calls] == ['GET', 'PUT']
    assert transport.calls[1][2]['json'] == desired
    assert_ack(session, node, desired, None)


@pytest.mark.asyncio
async def test_stale_put_reobserves_equal_revision_for_cas(session, crypto):
    node, desired = setup_node(session, crypto)
    old = copy.deepcopy(desired)
    old['revision'] = 0
    reported = copy.deepcopy(desired)
    reported['interfaces'][0]['bind_ip'] = '192.0.2.99'
    transport = Transport([response(old), (409, {'error': 'stale revision'}),
                           response(reported, runtime_verified=False)])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.OK
    assert [call[0] for call in transport.calls] == ['GET', 'PUT', 'GET']
    assert_ack(session, node, desired)


@pytest.mark.asyncio
async def test_ahead_revision_quarantines_without_put(session, crypto):
    node, desired = setup_node(session, crypto)
    ahead = copy.deepcopy(desired)
    ahead['revision'] += 1
    transport = Transport([response(ahead)])
    result = await push_node(session, node.id, transport=transport, crypto=crypto)
    assert result.status == PushStatus.REVISION_AHEAD
    assert [call[0] for call in transport.calls] == ['GET']
    observed = session.get(NodeObserved, node.id)
    assert observed.quarantine_node_revision == ahead['revision']
    assert observed.bind_ack_revision is None


@pytest.mark.asyncio
async def test_previous_ack_revoked_on_failed_new_revision(session, crypto):
    node, desired = setup_node(session, crypto)
    await push_node(session, node.id, transport=Transport([response(desired)]), crypto=crypto)
    old_revision = desired['revision']
    instance = session.scalar(select(service.Instance).where(service.Instance.name == 'wg0'))
    service.set_placement_bind(session, instance.id, node.id, None, crypto)
    new_state = current_state(session, node.id, crypto)
    assert new_state['revision'] > old_revision
    failure = httpx.ConnectError('offline', request=httpx.Request('GET', 'http://agent/v1/state'))
    result = await push_node(session, node.id, transport=Transport([failure]), crypto=crypto)
    assert result.status == PushStatus.FAILED
    assert session.get(NodeObserved, node.id).bind_ack_revision is None
