import copy
from contextlib import asynccontextmanager

import httpx
import pytest
from sqlalchemy import delete, select

from wgoctopus_orch import service
from wgoctopus_orch.models import NodeObserved, NodeRevision, NodeRevisionHistory
from wgoctopus_orch.push import PushStatus, push_node
from wgoctopus_orch.revision_history import current_state


class Transport:
    def __init__(self, responses):
        self.responses = iter(responses)

    @asynccontextmanager
    async def open(self, node):
        yield self

    async def request(self, method, path, **kwargs):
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


@pytest.mark.asyncio
async def test_verified_get_records_snapshot_and_redacted_bindings(session, crypto):
    node, desired = setup_node(session, crypto)
    applied = copy.deepcopy(desired)
    applied['interfaces'][0].pop('private_key', None)
    result = await push_node(session, node.id, transport=Transport([response(applied)]), crypto=crypto)
    assert result.status == PushStatus.OK
    session.commit()
    session.expire_all()
    observed = session.get(NodeObserved, node.id)
    history = session.get(NodeRevisionHistory, observed.bind_ack_history_id)
    assert observed.bind_ack_revision == desired['revision'] == history.revision
    assert observed.bind_ack_history_checksum == history.checksum
    assert observed.bind_ack_agent_checksum == 'agent-checksum'
    assert observed.bind_ack_map == {'wg0': {'bind_ip': '192.0.2.11', 'listen_port': 12000}}


@pytest.mark.asyncio
@pytest.mark.parametrize('mismatch', ['revision', 'name', 'bind_ip', 'listen_port', 'missing_history'])
async def test_unverified_get_does_not_ack(session, crypto, mismatch):
    node, desired = setup_node(session, crypto)
    applied = copy.deepcopy(desired)
    if mismatch == 'revision':
        applied['revision'] -= 1
        reply = (200, {'revision': desired['revision'], 'checksum': 'agent', 'state': applied, 'runtime_verified': True})
    else:
        if mismatch == 'missing_history':
            session.execute(delete(NodeRevisionHistory).where(NodeRevisionHistory.node_id == node.id))
        else:
            applied['interfaces'][0][mismatch] = {'name': 'other', 'bind_ip': '192.0.2.12', 'listen_port': 12001}[mismatch]
        reply = response(applied)
    await push_node(session, node.id, transport=Transport([reply]), crypto=crypto)
    observed = session.get(NodeObserved, node.id)
    assert observed is None or observed.bind_ack_revision is None


@pytest.mark.asyncio
@pytest.mark.parametrize('evidence', [False, None, 1, 'true', [], {}])
@pytest.mark.parametrize('cleared', [False, True])
async def test_runtime_evidence_is_required_and_revokes_prior_ack(session, crypto, evidence, cleared):
    node, desired = setup_node(session, crypto)
    if cleared:
        instance = session.scalar(select(service.Instance).where(service.Instance.name == 'wg0'))
        service.set_placement_bind(session, instance.id, node.id, None, crypto)
        desired = current_state(session, node.id, crypto)
    await push_node(session, node.id, transport=Transport([response(desired)]), crypto=crypto)
    session.commit()
    assert session.get(NodeObserved, node.id).bind_ack_revision == desired['revision']
    reply = response(desired, runtime_verified=evidence)
    if evidence is None:
        del reply[1]['runtime_verified']
    await push_node(session, node.id, transport=Transport([reply]), crypto=crypto)
    session.commit()
    session.expire_all()
    observed = session.get(NodeObserved, node.id)
    assert observed.bind_ack_revision is None
    assert observed.bind_ack_history_id is None
    assert observed.bind_ack_map is None


@pytest.mark.asyncio
async def test_legacy_delivery_without_bind_or_evidence(session, crypto):
    node = service.create_node(session, 'legacy', '192.0.2.10', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    desired = current_state(session, node.id, crypto)
    old = response({'revision': 0, 'interfaces': []})
    applied = response(desired)
    del old[1]['runtime_verified']
    del applied[1]['runtime_verified']
    outcome = await push_node(session, node.id, transport=Transport([old, (204, None), applied]), crypto=crypto)
    assert outcome.status == PushStatus.OK
    observed = session.get(NodeObserved, node.id)
    assert observed is None or observed.bind_ack_revision is None


@pytest.mark.asyncio
async def test_put_fallback_preserves_legacy_success_without_ack(session, crypto):
    node, desired = setup_node(session, crypto)
    old = copy.deepcopy(desired)
    old['revision'] = 0
    failure = httpx.ConnectError('offline', request=httpx.Request('GET', 'http://agent/v1/state'))
    result = await push_node(session, node.id, transport=Transport([response(old), (204, None), failure]), crypto=crypto)
    assert result.status == PushStatus.OK
    observed = session.get(NodeObserved, node.id)
    assert observed is None or observed.bind_ack_revision is None


@pytest.mark.asyncio
async def test_put_followed_by_get_records_ack(session, crypto):
    node, desired = setup_node(session, crypto)
    old = copy.deepcopy(desired)
    old['revision'] = 0
    result = await push_node(session, node.id, transport=Transport([response(old), (204, None), response(desired)]), crypto=crypto)
    assert result.status == PushStatus.OK
    assert session.get(NodeObserved, node.id).bind_ack_revision == desired['revision']


@pytest.mark.asyncio
async def test_previous_ack_remains_on_failed_new_revision(session, crypto):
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
    assert session.get(NodeObserved, node.id).bind_ack_revision == old_revision
