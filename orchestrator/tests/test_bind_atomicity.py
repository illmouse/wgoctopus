import pytest
from sqlalchemy import select

from wgoctopus_orch import service
from wgoctopus_orch.models import Event, NodeRevision, Placement
from bind_fixture import push_in_sync
from wgoctopus_orch.renderer import HopBindUnconfirmed, render_node_state
from wgoctopus_orch.revision_history import current_state
from test_verified_bind_ack import Transport, response


@pytest.mark.parametrize('address', ['127.0.0.1', '192.0.2.99'])
def test_api_invalid_create_is_atomic(tmp_path, crypto, monkeypatch, address):
    from fastapi.testclient import TestClient
    from test_smoke import BEARER, build

    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        node = service.create_node(s, 'node', '192.0.2.10', 'root', crypto=crypto)
        instance = service.create_instance(s, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
        nid, iid = node.id, instance.id
    with TestClient(app) as client:
        reconciler = app.state.reconciler
        kicks = list(reconciler.kicks)
        with sessions() as s:
            revision = s.get(NodeRevision, nid).desired_revision
            events = len(s.scalars(select(Event)).all())
        response = client.put(f'/v1/instances/{iid}/placements/{nid}', json={'bind_ip': address}, headers=BEARER)
        assert response.status_code == 422
        with sessions() as s:
            assert s.scalar(select(Placement).where(Placement.instance_id == iid)) is None
            assert s.get(NodeRevision, nid).desired_revision == revision
            assert len(s.scalars(select(Event)).all()) == events
        assert reconciler.kicks == kicks
    engine.dispose()


@pytest.mark.asyncio
async def test_hop_validation_uses_bind(session, crypto):
    hop = service.create_node(session, 'hop', '192.0.2.1', 'root', kind='hop', hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
    node = service.create_node(session, 'node', 'example.invalid', 'root', addresses=['192.0.2.11', '192.0.2.1'], crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.create_hop_link(session, hop.id, instance.id, crypto=crypto)
    service.place(session, instance.id, node.id, bind_ip='192.0.2.11', crypto=crypto)
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)
    state = current_state(session, node.id, crypto)
    await push_in_sync(session, node.id, transport=Transport([response(state)]), crypto=crypto)
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
    revisions = [session.get(NodeRevision, n.id).desired_revision for n in (node, hop)]
    events = len(session.scalars(select(Event)).all())
    for address in (None, '192.0.2.1'):
        with pytest.raises(ValueError):
            service.set_placement_bind(session, instance.id, node.id, address, crypto)
        assert [session.get(NodeRevision, n.id).desired_revision for n in (node, hop)] == revisions
        assert len(session.scalars(select(Event)).all()) == events
        assert session.scalar(select(Placement).where(Placement.instance_id == instance.id)).bind_ip == '192.0.2.11'
