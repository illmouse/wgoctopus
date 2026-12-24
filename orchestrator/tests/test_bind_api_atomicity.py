from fastapi.testclient import TestClient
from sqlalchemy import select
from test_smoke import BEARER, build

from wgoctopus_orch import service
from wgoctopus_orch.models import Event, NodeRevision, Placement


def test_invalid_update_and_noop_have_no_side_effects(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        node = service.create_node(s, 'node', '192.0.2.10', 'root', addresses=['192.0.2.11'], crypto=crypto)
        instance = service.create_instance(s, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
        service.place(s, instance.id, node.id, bind_ip='192.0.2.11', crypto=crypto)
        nid, iid = node.id, instance.id
    with TestClient(app) as client:
        reconciler = app.state.reconciler
        kicks = list(reconciler.kicks)
        with sessions() as s:
            revision = s.get(NodeRevision, nid).desired_revision
            events = len(s.scalars(select(Event)).all())
        path = f'/v1/instances/{iid}/placements/{nid}'
        assert client.put(path, json={'bind_ip': '192.0.2.11'}, headers=BEARER).status_code == 200
        assert client.put(path, json={'bind_ip': '192.0.2.99', 'weight': 7}, headers=BEARER).status_code == 422
        with sessions() as s:
            placement = s.scalar(select(Placement).where(Placement.instance_id == iid))
            assert (placement.bind_ip, placement.weight, placement.role) == ('192.0.2.11', 1, 'active')
            assert s.get(NodeRevision, nid).desired_revision == revision
            assert len(s.scalars(select(Event)).all()) == events
        assert reconciler.kicks == kicks
    engine.dispose()


def test_create_with_bind_publishes_once(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        node = service.create_node(s, 'node', '192.0.2.10', 'root', addresses=['192.0.2.11'], crypto=crypto)
        instance = service.create_instance(s, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
        nid, iid = node.id, instance.id
        revision = s.get(NodeRevision, nid).desired_revision

    calls = []
    original_bump = service.bump_revision

    def record_bump(session, node_id, *args, **kwargs):
        calls.append(node_id)
        return original_bump(session, node_id, *args, **kwargs)

    monkeypatch.setattr(service, 'bump_revision', record_bump)
    with TestClient(app) as client:
        response = client.put(f'/v1/instances/{iid}/placements/{nid}',
                              json={'bind_ip': '192.0.2.11'}, headers=BEARER)
        assert response.status_code == 200
        assert response.json()['bind_ip'] == '192.0.2.11'
    with sessions() as s:
        placement = s.scalar(select(Placement).where(Placement.instance_id == iid))
        assert placement.bind_ip == '192.0.2.11'
        assert placement.bind_ack_required is True
        assert s.get(NodeRevision, nid).desired_revision == revision + 1
        events = s.scalars(select(Event).where(Event.subject == str(nid), Event.kind == 'node.revision')).all()
        assert len([event for event in events if event.data.get('revision') == revision + 1]) == 1
    assert calls.count(nid) == 1
    engine.dispose()
