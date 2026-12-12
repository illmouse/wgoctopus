"""Instance overview forms use existing guarded UI/service operations."""


import pytest
from test_smoke import BEARER, TOKEN, csrf_of, login, make_instance
from test_smoke import ui as ui_fixture

from wgoctopus_orch import service_users, webauth
from wgoctopus_orch.models import Instance, Node

ui = ui_fixture


def overview(client, iid):
    response = client.get(f"/ui/instances/{iid}")
    assert response.status_code == 200, response.text
    return response.text.split('id="tab-overview"', 1)[1].split('id="tab-peers"', 1)[0]


def test_placement_forms_and_creation_hint(ui):
    client, _ = ui
    instance, _, _ = make_instance(client)
    login(client)
    text = overview(client, instance['id'])
    assert f"/ui/instances/{instance['id']}/placements" in text
    assert 'add-placement' in text and 'Make active' in text and 'Disconnect' in text
    settings = client.get(f"/ui/instances/{instance['id']}").text.split('id="tab-settings"')[1]
    assert 'add-placement' not in settings
    page = client.get('/ui/instances/new').text
    assert 'Interface IP address (CIDR)' in page
    assert '10.10.0.1/24' in page and 'Not the network address (10.10.0.0/24)' in page
    assert 'or the public endpoint' in page


@pytest.mark.parametrize('node_value,default,source,value', [
    ('node-wan', 'default-wan', 'Active node override', 'node-wan'),
    (None, 'default-wan', 'Instance default', 'default-wan'),
    (None, None, 'Agent automatic', 'Agent automatic'),
])
def test_configured_egress_precedence(ui, node_value, default, source, value):
    client, sessions = ui
    instance, node, _ = make_instance(client)
    with sessions.begin() as s:
        s.get(Instance, instance['id']).egress_interface = default
        s.get(Node, node['id']).egress_interface = node_value
        s.get(Node, node['id']).snat_ip = '198.51.100.8'
        s.get(Instance, instance['id']).snat_ip = '198.51.100.9'
    login(client)
    text = overview(client, instance['id'])
    assert 'not observed runtime state' in text
    assert source in text and value in text and node['name'] in text
    assert '198.51.100.8' in text and '198.51.100.9' not in text
    page = client.get(f"/ui/instances/{instance['id']}").text
    assert 'Default source IP (SNAT)' in page and '198.51.100.9' in page


def test_hop_forms_csrf_confirmation_and_return(ui):
    client, sessions = ui
    instance, active, _ = make_instance(client)
    with sessions.begin() as s:
        s.get(Node, active['id']).backend_ip = '192.0.2.10'
    hop = client.post('/v1/nodes', headers=BEARER, json={
        'name': 'hop-overview', 'kind': 'hop', 'ssh_host': '198.51.100.4',
        'ssh_user': 'root', 'agent_token': TOKEN, 'hop_ip': '198.51.100.4',
        'wan_interface': 'eth0',
    })
    assert hop.status_code == 201, hop.text
    hid, iid = hop.json()['id'], instance['id']
    login(client)
    data = {'hop_id': hid, 'instance_id': iid, 'return_instance': iid}
    assert client.post('/ui/failover/links', data=data).status_code == 403
    response = client.post('/ui/failover/links', data=data, headers=csrf_of(client))
    assert response.status_code == 303, response.text
    assert response.headers['location'] == f'/ui/instances/{iid}?tab=overview'
    text = overview(client, iid)
    assert f'/ui/failover/links/{hid}/{iid}/delete' in text
    assert 'Global failover policy' in text and 'not just this instance' in text
    assert 'Per-instance failover overrides are not supported' in text
    assert 'name="return_instance"' in text and 'name="_csrf"' in text
    removal = text.split(f'/ui/failover/links/{hid}/{iid}/delete', 1)[1].split('>', 1)[0]
    assert 'hx-confirm=' in removal and 'data-confirm-form=' not in removal
    url = f'/ui/failover/links/{hid}/{iid}/delete'
    assert client.post(url, data=data, headers=csrf_of(client)).status_code == 400
    data['confirm'] = 'yes'
    assert client.post(url, data=data).status_code == 403
    response = client.post(url, data=data, headers=csrf_of(client))
    assert response.status_code == 303
    assert response.headers['location'] == f'/ui/instances/{iid}?tab=overview'
    assert 'No hop links for this instance.' in overview(client, iid)
    assert client.get('/ui/failover').status_code == 200


def test_global_settings_csrf_and_return(ui):
    client, _ = ui
    instance, _, _ = make_instance(client)
    login(client)
    data = {'mode': 'confirm', 'return_instance': instance['id']}
    assert client.post('/ui/failover/settings', data=data).status_code == 403
    response = client.post('/ui/failover/settings', data=data, headers=csrf_of(client))
    assert response.status_code == 303, response.text
    assert response.headers['location'] == f"/ui/instances/{instance['id']}?tab=overview"
    data['return_instance'] = 'https://evil.example'
    response = client.post('/ui/failover/settings', data=data, headers=csrf_of(client))
    assert response.headers['location'] == '/ui/failover'


@pytest.mark.parametrize('role', ['viewer', 'operator', 'user'])
def test_roles_and_scoped_user_no_infrastructure(ui, role):
    client, sessions = ui
    instance, _, _ = make_instance(client)
    with sessions.begin() as s:
        webauth.create_account(s, 'overview_role', 'long-enough-password', role)
        if role == 'user':
            service_users.grant_instance_access(s, 'overview_role', instance['id'])
    login(client, 'overview_role')
    text = overview(client, instance['id'])
    assert 'action="/ui/failover/links"' not in text
    assert 'id="failover-settings"' not in text
    if role == 'user':
        for forbidden in ('Placements', 'Configured effective egress', 'Global failover', '/ui/nodes/', 'Hop links'):
            assert forbidden not in text
    else:
        assert 'Placements' in text and 'Configured effective egress' in text
        assert ('>Make active</button>' in text) == (role == 'operator')
    csrf = client.get(f"/ui/instances/{instance['id']}").text.split('name="csrf-token" content="', 1)[1].split('"', 1)[0]
    for url in ('/ui/failover/links', '/ui/failover/settings',
                f"/ui/failover/links/999/{instance['id']}/delete"):
        assert client.post(url, headers={'X-CSRF-Token': csrf}).status_code == 403


def test_no_active_placement_does_not_claim_effective_configuration(ui):
    client, _ = ui
    response = client.post('/v1/instances', headers=BEARER, json={
        'name': 'unplaced', 'listen_port': 51999, 'address': '10.10.0.1/24',
    })
    assert response.status_code == 201
    login(client)
    assert 'No effective active-placement configuration until a node is active.' in overview(client, response.json()['id'])
