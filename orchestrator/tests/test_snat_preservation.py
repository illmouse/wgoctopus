import pytest
from sqlalchemy import select
from test_smoke import PW, csrf_of, login, make_instance
from test_smoke import ui as ui_fixture

from wgoctopus_orch import webauth
from wgoctopus_orch.models import Event, Instance, Node, NodeAddress, NodeRevision, WebSession

ui = ui_fixture
LEGACY = '198.51.100.7'
REGISTERED = '198.51.100.8'


def state(client, sessions, iid, node_ids):
    with sessions() as s:
        inst = s.get(Instance, iid)
        return (
            (inst.snat_ip, inst.egress_interface, inst.client_dns),
            tuple(s.get(Node, nid).snat_ip for nid in node_ids),
            tuple(s.get(NodeRevision, nid).desired_revision for nid in node_ids),
            tuple(s.scalars(select(Event.id).order_by(Event.id))),
            list(client.app.state.reconciler.kicks),
        )


@pytest.mark.parametrize('registered', [False, True])
@pytest.mark.parametrize('scope', ['node', 'instance'])
def test_preserve_and_explicit_changes(ui, registered, scope):
    client, sessions = ui
    instance, first, second = make_instance(client)
    iid, nid = instance['id'], first['id']
    ids = [nid, second['id']]
    with sessions.begin() as s:
        inst = s.get(Instance, iid)
        inst.snat_ip, inst.egress_interface, inst.client_dns = LEGACY, 'eth0', '1.1.1.1'
        if scope == 'node':
            s.get(Node, nid).snat_ip = LEGACY
        if registered:
            for node_id in ids:
                s.add(NodeAddress(node_id=node_id, address=REGISTERED))
    login(client)
    headers = csrf_of(client)
    url = f'/ui/nodes/{nid}/snat' if scope == 'node' else f'/ui/instances/{iid}/network'
    before = state(client, sessions, iid, ids)
    for data in ({}, {'snat_ip': LEGACY}):
        assert client.post(url, data=data, headers=headers).status_code == 303
        assert state(client, sessions, iid, ids) == before
    for value in ('invalid-ip', '198.51.100.99' if registered else 'invalid-ip'):
        assert client.post(url, data={'snat_ip': value}, headers=headers).status_code == 422
        assert state(client, sessions, iid, ids) == before
    assert client.post(url, data={'snat_ip': REGISTERED}, headers=headers).status_code == 303
    changed = state(client, sessions, iid, ids)
    assert (changed[1][0] if scope == 'node' else changed[0][0]) == REGISTERED
    assert changed[2] != before[2] and len(changed[4]) > len(before[4])
    assert client.post(url, data={'snat_ip': ''}, headers=headers).status_code == 303
    cleared = state(client, sessions, iid, ids)
    assert (cleared[1][0] if scope == 'node' else cleared[0][0]) is None
    assert cleared[2] != changed[2] and len(cleared[4]) > len(changed[4])
    if scope == 'instance':
        assert cleared[0][1:] == ('eth0', '1.1.1.1')


def test_instance_partial_and_dns_effects(ui):
    client, sessions = ui
    instance, first, second = make_instance(client)
    iid, ids = instance['id'], [first['id'], second['id']]
    with sessions.begin() as s:
        inst = s.get(Instance, iid)
        inst.snat_ip, inst.egress_interface, inst.client_dns = LEGACY, 'eth0', '1.1.1.1'
        s.add(NodeAddress(node_id=ids[0], address=REGISTERED))
    login(client)
    headers = csrf_of(client)
    url = f'/ui/instances/{iid}/network'
    before = state(client, sessions, iid, ids)
    assert client.post(url, data={'client_dns': '8.8.8.8'}, headers=headers).status_code == 303
    dns = state(client, sessions, iid, ids)
    assert dns[0] == (LEGACY, 'eth0', '8.8.8.8')
    assert dns[2] == before[2] and len(dns[3]) == len(before[3]) + 1 and len(dns[4]) > len(before[4])
    assert client.post(url, data={'egress_interface': '', 'client_dns': ''}, headers=headers).status_code == 303
    assert state(client, sessions, iid, ids)[0] == (LEGACY, None, None)


@pytest.mark.parametrize('role', ['admin', 'operator', 'viewer', 'user'])
def test_permissions_and_csrf(ui, role):
    client, sessions = ui
    instance, node, other = make_instance(client)
    with sessions.begin() as s:
        if role not in ('admin', 'operator'):
            webauth.create_account(s, role, PW, role)
    login(client, 'ops' if role == 'operator' else role)
    with sessions() as s:
        headers = {'X-CSRF-Token': s.scalar(select(WebSession.csrf_token))}
    urls = [f"/ui/nodes/{node['id']}/snat", f"/ui/instances/{instance['id']}/network"]
    before = state(client, sessions, instance['id'], [node['id'], other['id']])
    for url in urls:
        assert client.post(url, data={'snat_ip': REGISTERED}).status_code == 403
        result = client.post(url, data={'snat_ip': REGISTERED}, headers=headers)
        assert result.status_code == (303 if role == 'admin' else 403)
    if role != 'admin':
        assert state(client, sessions, instance['id'], [node['id'], other['id']]) == before
