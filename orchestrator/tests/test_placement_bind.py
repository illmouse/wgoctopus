import pytest
from sqlalchemy import select

from wgoctopus_orch import service
from wgoctopus_orch.models import Event, NodeRevision, Placement
from wgoctopus_orch.renderer import HopBindUnconfirmed, render_node_state
from bind_fixture import push_in_sync
from wgoctopus_orch.revision_history import current_state
from test_verified_bind_ack import Transport, response


@pytest.mark.asyncio
async def test_bind_changes_hop_and_is_transactional(session, crypto):
    hop = service.create_node(session, 'hop', '192.0.2.1', 'root', kind='hop',
                              hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
    node = service.create_node(session, 'node', '192.0.2.10', 'root', crypto=crypto,
                               addresses=['192.0.2.11'])
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    service.create_hop_link(session, hop.id, instance.id, crypto=crypto)
    before = [session.get(NodeRevision, n.id).desired_revision for n in (node, hop)]
    assert service.set_placement_bind(session, instance.id, node.id, '192.0.2.11', crypto)
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)
    after = [session.get(NodeRevision, n.id).desired_revision for n in (node, hop)]
    assert after == [before[0] + 1, before[1]]
    state = current_state(session, node.id, crypto)
    await push_in_sync(session, node.id, transport=Transport([response(state)]), crypto=crypto)
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
    assert not service.set_placement_bind(session, instance.id, node.id, '192.0.2.11', crypto)
    with pytest.raises(ValueError):
        service.set_placement_bind(session, instance.id, node.id, '192.0.2.12', crypto)
    assert [session.get(NodeRevision, n.id).desired_revision for n in (node, hop)] == after
    assert session.scalar(select(Placement).where(Placement.instance_id == instance.id)).bind_ip == '192.0.2.11'


@pytest.mark.parametrize('address', ['0.0.0.0', '127.0.0.1', '169.254.1.1', '224.0.0.1', '255.255.255.255', '::1', '192.168.001.1', ' 192.0.2.1'])
def test_invalid_bind(session, crypto, address):
    node = service.create_node(session, 'node', '192.0.2.10', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    revision = session.get(NodeRevision, node.id).desired_revision
    events = len(session.scalars(select(Event)).all())
    with pytest.raises(ValueError, match='canonical unicast IPv4'):
        service.set_placement_bind(session, instance.id, node.id, address, crypto)
    assert session.get(NodeRevision, node.id).desired_revision == revision
    assert len(session.scalars(select(Event)).all()) == events


def test_bind_api(tmp_path, crypto, monkeypatch):
    from fastapi.testclient import TestClient
    from test_smoke import BEARER, build

    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        node = service.create_node(s, 'node', '192.0.2.10', 'root', crypto=crypto, addresses=['192.0.2.11'])
        instance = service.create_instance(s, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
        nid, iid = node.id, instance.id
    with TestClient(app) as client:
        path = f'/v1/instances/{iid}/placements/{nid}'
        assert client.put(path, json={}, headers=BEARER).json()['bind_ip'] is None
        response = client.put(path, json={'bind_ip': '192.0.2.11'}, headers=BEARER)
        assert response.status_code == 200, response.text
        assert response.json()['bind_ip'] == '192.0.2.11'
        assert client.get(f'/v1/instances/{iid}', headers=BEARER).json()['placements'][0]['bind_ip'] == '192.0.2.11'
        assert client.put(path, json={}, headers=BEARER).json()['bind_ip'] == '192.0.2.11'
        with sessions() as s:
            revision = s.get(NodeRevision, nid).desired_revision
        assert client.put(path, json={'bind_ip': '192.0.2.12'}, headers=BEARER).status_code == 422
        with sessions() as s:
            assert s.get(NodeRevision, nid).desired_revision == revision
        assert client.put(path, json={'bind_ip': None}, headers=BEARER).json()['bind_ip'] is None
    engine.dispose()
