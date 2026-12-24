from sqlalchemy import select
from test_smoke import csrf_of, login, make_instance
from test_smoke import ui as ui_fixture

from wgoctopus_orch.models import NodeAddress, Placement

ui = ui_fixture


def test_bind_editor_guards_and_changes(ui):
    client, sessions = ui
    instance, node, other = make_instance(client)
    iid, nid = instance['id'], node['id']
    with sessions.begin() as s:
        s.add_all([NodeAddress(node_id=nid, address='192.0.2.10'),
                   NodeAddress(node_id=other['id'], address='192.0.2.20')])
    login(client)
    url = f'/ui/instances/{iid}/placements/{nid}/bind'
    page = client.get(f'/ui/instances/{iid}').text
    editor = page.split(f'action="{url}"', 1)[1].split('</form>', 1)[0]
    assert '192.0.2.10' in editor and '192.0.2.20' not in editor
    assert 'not client SNAT' in editor and 'Legacy / unset' in editor
    rec = client.app.state.reconciler
    rec.kicks.clear()
    assert client.post(url, data={'bind_ip': '192.0.2.10'}).status_code == 403
    headers = csrf_of(client)
    assert client.post(url, data={'bind_ip': '192.0.2.20'}, headers=headers).status_code == 422
    assert client.post(url, data={}, headers=headers).status_code == 303
    assert rec.kicks == []
    assert client.post(url, data={'bind_ip': '192.0.2.10'}, headers=headers).status_code == 303
    assert any(k[0] == nid for k in rec.kicks)
    rec.kicks.clear()
    assert '192.0.2.10' in client.get(f'/ui/instances/{iid}').text
    assert client.post(url, data={'bind_ip': '192.0.2.10'}, headers=headers).status_code == 303
    assert rec.kicks == []
    assert client.post(url, data={'bind_ip': ''}, headers=headers).status_code == 303
    assert any(k[0] == nid for k in rec.kicks)
    with sessions() as s:
        assert s.scalar(select(Placement).where(Placement.instance_id == iid, Placement.node_id == nid)).bind_ip is None
    login(client, 'ops')
    assert client.post(url, data={'bind_ip': '192.0.2.10'}, headers=csrf_of(client)).status_code == 403
    assert f'action="{url}"' not in client.get(f'/ui/instances/{iid}').text


def test_bind_change_kicks_linked_hop(ui):
    from test_smoke import BEARER, TOKEN

    from wgoctopus_orch.models import Node

    client, sessions = ui
    instance, node, _ = make_instance(client)
    iid, nid = instance['id'], node['id']
    with sessions.begin() as s:
        s.get(Node, nid).backend_ip = '192.0.2.10'
        s.add(NodeAddress(node_id=nid, address='192.0.2.10'))
    response = client.post('/v1/nodes', headers=BEARER, json={
        'name': 'bind-hop', 'kind': 'hop', 'ssh_host': '198.51.100.4',
        'ssh_user': 'root', 'agent_token': TOKEN, 'hop_ip': '198.51.100.4',
        'wan_interface': 'eth0',
    })
    assert response.status_code == 201
    hid = response.json()['id']
    login(client)
    headers = csrf_of(client)
    assert client.post('/ui/failover/links', data={'hop_id': hid, 'instance_id': iid}, headers=headers).status_code == 303
    rec = client.app.state.reconciler
    rec.kicks.clear()
    url = f'/ui/instances/{iid}/placements/{nid}/bind'
    assert client.post(url, data={'bind_ip': '192.0.2.10'}, headers=headers).status_code == 303
    assert {node_id for node_id, kwargs in rec.kicks} == {nid, hid}
    assert all(not kwargs for _, kwargs in rec.kicks)
    rec.kicks.clear()
    assert client.post(url, data={'bind_ip': '192.0.2.10'}, headers=headers).status_code == 303
    assert rec.kicks == []
