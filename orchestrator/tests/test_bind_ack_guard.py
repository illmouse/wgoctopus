import pytest
from sqlalchemy import delete, select

from wgoctopus_orch import service
from wgoctopus_orch.models import NodeRevision, NodeRevisionHistory, Placement
from wgoctopus_orch.renderer import HopBindUnconfirmed, render_node_state


def setup_route(session, crypto, *, bind_ip=None):
    hop = service.create_node(session, 'hop', '192.0.2.1', 'root', kind='hop',
                              hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
    node = service.create_node(session, 'backend', '192.0.2.10', 'root',
                               addresses=['192.0.2.11'], crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.create_hop_link(session, hop.id, instance.id, crypto=crypto)
    service.place(session, instance.id, node.id, bind_ip=bind_ip, crypto=crypto)
    return hop, node, instance


async def reconcile_verified(session, crypto, node_id, state):
    from sqlalchemy.orm import sessionmaker
    from test_verified_bind_ack import Transport, response
    from wgoctopus_orch.config import Settings
    from wgoctopus_orch.push import PushStatus
    from wgoctopus_orch.reconciler import Reconciler

    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    reconciler = Reconciler(factory, lambda _: Transport([response(state)]),
                            Settings(scrape_enabled=False), crypto=crypto)
    outcomes = await reconciler.reconcile_once([node_id])
    assert outcomes[node_id].status in {PushStatus.OK, PushStatus.UP_TO_DATE}
    session.expire_all()


def test_bind_clear_survives_history_pruning(session, crypto):
    hop, node, instance = setup_route(session, crypto)
    old_hop = session.get(NodeRevision, hop.id).desired_revision
    old_state = render_node_state(session, hop.id, crypto)
    backend_revision = session.get(NodeRevision, node.id).desired_revision
    assert service.set_placement_bind(session, instance.id, node.id, '192.0.2.11', crypto)
    assert session.get(NodeRevision, node.id).desired_revision > backend_revision
    assert render_node_state(session, node.id, crypto)['interfaces'][0]['bind_ip'] == '192.0.2.11'
    assert session.get(NodeRevision, hop.id).desired_revision == old_hop
    assert service.set_placement_bind(session, instance.id, node.id, None, crypto)
    assert 'bind_ip' not in render_node_state(session, node.id, crypto)['interfaces'][0]
    session.execute(delete(NodeRevisionHistory).where(NodeRevisionHistory.node_id == node.id))
    session.commit()
    placement = session.scalar(select(Placement).where(Placement.instance_id == instance.id))
    assert placement.bind_ack_required is True
    assert session.get(NodeRevision, hop.id).desired_revision == old_hop
    saved = session.scalar(select(NodeRevisionHistory).where(
        NodeRevisionHistory.node_id == hop.id, NodeRevisionHistory.revision == old_hop))
    assert saved is not None
    import json
    assert json.loads(crypto.decrypt(saved.encrypted_state)) == old_state
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)


def test_initial_explicit_bind_blocks_hop(session, crypto):
    hop, node, instance = setup_route(session, crypto, bind_ip='192.0.2.11')
    assert session.scalar(select(Placement).where(Placement.instance_id == instance.id)).bind_ack_required
    assert render_node_state(session, node.id, crypto)['interfaces'][0]['bind_ip'] == '192.0.2.11'
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)


def test_legacy_null_remains_routable(session, crypto):
    hop, node, instance = setup_route(session, crypto)
    placement = session.scalar(select(Placement).where(Placement.instance_id == instance.id))
    assert not placement.bind_ack_required
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.10'


def test_missing_hop_snapshot_does_not_publish_empty_route(session, crypto):
    hop, node, instance = setup_route(session, crypto)
    old_revision = session.get(NodeRevision, hop.id).desired_revision
    session.execute(delete(NodeRevisionHistory).where(NodeRevisionHistory.node_id == hop.id))
    assert service.set_placement_bind(session, instance.id, node.id, '192.0.2.11', crypto)
    assert service.set_placement_bind(session, instance.id, node.id, None, crypto)
    session.execute(delete(NodeRevisionHistory).where(NodeRevisionHistory.node_id == node.id))
    session.flush()
    assert session.get(NodeRevision, hop.id).desired_revision == old_revision
    assert not session.scalars(select(NodeRevisionHistory).where(NodeRevisionHistory.node_id == hop.id)).all()
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)


def test_unrelated_hop_errors_propagate(session, crypto, monkeypatch):
    hop, node, instance = setup_route(session, crypto)
    original = service.bump_revision

    def fail_hop(session, node_id, *args, **kwargs):
        if node_id == hop.id:
            raise RuntimeError('unrelated failure')
        return original(session, node_id, *args, **kwargs)

    monkeypatch.setattr(service, 'bump_revision', fail_hop)
    with pytest.raises(RuntimeError, match='unrelated failure'):
        service.set_placement_bind(session, instance.id, node.id, '192.0.2.11', crypto)


@pytest.mark.asyncio
async def test_bind_clear_and_same_revision_drift_is_ignored(session, crypto):
    import copy
    from test_verified_bind_ack import Transport, response
    from wgoctopus_orch.models import NodeObserved
    from wgoctopus_orch.push import push_node
    from wgoctopus_orch.revision_history import current_state

    hop, node, instance = setup_route(session, crypto, bind_ip='192.0.2.11')
    state = current_state(session, node.id, crypto)
    result = await push_node(session, node.id, transport=Transport([response(state)]), crypto=crypto)
    assert result.status == 'ok'
    assert session.get(NodeObserved, node.id).bind_ack_revision == state['revision']
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)
    await reconcile_verified(session, crypto, node.id, state)
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
    old_hop = session.get(NodeRevision, hop.id).desired_revision
    assert service.set_placement_bind(session, instance.id, node.id, None, crypto)
    assert session.get(NodeRevision, hop.id).desired_revision == old_hop
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)
    state = current_state(session, node.id, crypto)
    await push_node(session, node.id, transport=Transport([response(state)]), crypto=crypto)
    await reconcile_verified(session, crypto, node.id, state)
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.10'
    assert session.scalar(select(Placement).where(Placement.instance_id == instance.id)).bind_ack_required
    session.commit()
    drift = copy.deepcopy(state)
    drift['interfaces'][0]['bind_ip'] = '192.0.2.11'
    result = await push_node(session, node.id, transport=Transport([response(drift)]), crypto=crypto)
    assert result.status == 'up_to_date'
    assert session.get(NodeObserved, node.id).bind_ack_revision == state['revision']
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.10'



@pytest.mark.asyncio
@pytest.mark.parametrize('damage', ['history', 'checksum', 'map', 'snapshot', 'pointer'])
async def test_verified_ack_requires_intact_current_provenance(session, crypto, damage):
    from test_verified_bind_ack import Transport, response
    from wgoctopus_orch.models import NodeObserved
    from wgoctopus_orch.push import push_node
    from wgoctopus_orch.revision_history import current_state

    hop, node, instance = setup_route(session, crypto, bind_ip='192.0.2.11')
    state = current_state(session, node.id, crypto)
    await push_node(session, node.id, transport=Transport([response(state)]), crypto=crypto)
    await reconcile_verified(session, crypto, node.id, state)
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
    observed = session.get(NodeObserved, node.id)
    history = session.get(NodeRevisionHistory, observed.bind_ack_history_id)
    if damage == 'history':
        session.delete(history)
    elif damage == 'checksum':
        observed.bind_ack_history_checksum = 'other'
    elif damage == 'map':
        observed.bind_ack_map = {}
    elif damage == 'snapshot':
        history.encrypted_state = crypto.encrypt('{}')
    else:
        session.get(NodeRevision, node.id).desired_revision += 1
    session.flush()
    session.expire_all()
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)


@pytest.mark.asyncio
@pytest.mark.parametrize('observation', ['ahead', 'behind_rejected', 'behind_get_failed', 'post_put_ahead'])
async def test_observation_ack_and_quarantine(session, crypto, observation):
    import copy
    import httpx
    from test_verified_bind_ack import Transport, response
    from wgoctopus_orch.models import NodeObserved
    from wgoctopus_orch.push import PushStatus, push_node
    from wgoctopus_orch.revision_history import current_state

    hop, node, instance = setup_route(session, crypto, bind_ip='192.0.2.11')
    desired = current_state(session, node.id, crypto)
    await push_node(session, node.id, transport=Transport([response(desired)]), crypto=crypto)
    await reconcile_verified(session, crypto, node.id, desired)
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.11'

    remote = copy.deepcopy(desired)
    remote['revision'] += 1 if observation == 'ahead' else -1
    if observation == 'ahead':
        remote['interfaces'][0]['bind_ip'] = '192.0.2.12'
    replies = [response(remote, runtime_verified=False)]
    if observation == 'behind_rejected':
        replies.append((422, {}))
    elif observation == 'behind_get_failed':
        replies.extend([(204, None), httpx.ConnectError('offline', request=httpx.Request('GET', 'http://agent/v1/state'))])
    elif observation == 'post_put_ahead':
        ahead = copy.deepcopy(remote)
        ahead['revision'] = desired['revision'] + 1
        replies.extend([(204, None), response(ahead, runtime_verified=True)])
    result = await push_node(session, node.id, transport=Transport(replies), crypto=crypto)
    expected = {'ahead': PushStatus.REVISION_AHEAD, 'behind_rejected': PushStatus.INVALID,
                'behind_get_failed': PushStatus.OK, 'post_put_ahead': PushStatus.OK}
    assert result.status == expected[observation]
    session.commit()
    session.expire_all()
    observed = session.get(NodeObserved, node.id)
    if observation in {'behind_get_failed', 'post_put_ahead'}:
        assert observed.bind_ack_revision == desired['revision']
        assert observed.quarantine_node_revision is None
        await reconcile_verified(session, crypto, node.id, desired)
        assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
        return
    assert observed.bind_ack_revision is None
    assert observed.bind_ack_history_id is None
    assert observed.bind_ack_history_checksum is None
    assert observed.bind_ack_agent_checksum is None
    assert observed.bind_ack_map is None
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)

    if observation == 'ahead':
        assert observed.quarantine_node_revision == desired['revision'] + 1
        blocked = await push_node(session, node.id, transport=Transport([]), crypto=crypto)
        assert blocked.status == PushStatus.REVISION_AHEAD
        # Simulate an explicit operator decision, not a successful GET clearing quarantine.
        observed.quarantine_node_revision = None
        session.commit()
    await push_node(session, node.id, transport=Transport([response(desired)]), crypto=crypto)
    session.commit()
    session.expire_all()
    assert session.get(NodeObserved, node.id).bind_ack_revision == desired['revision']
    await reconcile_verified(session, crypto, node.id, desired)
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
