from types import SimpleNamespace

import pytest

from wgoctopus_orch import service
from wgoctopus_orch.backend import backend_details, hop_link_details
from wgoctopus_orch.renderer import active_placement, render_node_state


@pytest.mark.parametrize('host', ['node.example', '::1', '-', '127.0.0.2', '0.0.0.0', '224.0.0.1', '169.254.1.1', '255.255.255.255'])
def test_backend_fallback_rejects_non_unicast_ipv4(host):
    assert backend_details(SimpleNamespace(ssh_host=host, backend_ip=None)) == {
        'backend_ip_effective': None, 'backend_ip_source': 'missing'}


def test_backend_override_wins_and_invalid_override_does_not_fallback():
    node = SimpleNamespace(ssh_host='192.0.2.10', backend_ip=None)
    assert backend_details(node)['backend_ip_effective'] == '192.0.2.10'
    assert backend_details(node)['backend_ip_source'] == 'ssh_host'
    node.backend_ip = '10.0.0.2'
    assert backend_details(node)['backend_ip_effective'] == '10.0.0.2'
    assert backend_details(node)['backend_ip_source'] == 'explicit'
    node.backend_ip = '127.0.0.1'
    assert backend_details(node)['backend_ip_effective'] is None


def test_hop_fallback_render_and_activation_guards(session, crypto):
    hop = service.create_node(session, 'hop', '192.0.2.1', 'root', kind='hop',
                              hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
    node = service.create_node(session, 'backend', '192.0.2.10', 'root', crypto=crypto)
    bad = service.create_node(session, 'dns', 'node.example', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    service.create_hop_link(session, hop.id, instance.id, crypto=crypto)
    details = hop_link_details(session, hop.id, instance.id)
    assert details['ready'] and details['backend_ip_source'] == 'ssh_host'
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == node.ssh_host
    service.place(session, instance.id, bad.id, role='standby', crypto=crypto)
    with pytest.raises(ValueError, match='backend_ip_missing'):
        service.switch_active(session, instance.id, bad.id, crypto=crypto)
    assert active_placement(session, instance.id).role == 'active'
    bad.backend_ip = '192.0.2.11'
    service.switch_active(session, instance.id, bad.id, crypto=crypto)
    assert hop_link_details(session, hop.id, instance.id)['backend_ip_source'] == 'explicit'


def test_link_and_active_placement_validation(session, crypto):
    hop = service.create_node(session, 'hop', '192.0.2.1', 'root', kind='hop',
                              hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
    bad = service.create_node(session, 'bad', 'node.example', 'root', crypto=crypto)
    first = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, first.id, bad.id, crypto=crypto)
    with pytest.raises(ValueError, match='backend_ip_missing'):
        service.create_hop_link(session, hop.id, first.id, crypto=crypto)
    second = service.create_instance(session, 'wg1', 12001, '10.0.1.1/24', crypto=crypto)
    service.create_hop_link(session, hop.id, second.id, crypto=crypto)
    assert hop_link_details(session, hop.id, second.id)['reason'] == 'no_active_placement'
    with pytest.raises(ValueError, match='backend_ip_missing'):
        service.place(session, second.id, bad.id, crypto=crypto)
    bad.backend_ip = hop.hop_ip
    with pytest.raises(ValueError, match='backend_ip_matches_hop'):
        service.place(session, second.id, bad.id, crypto=crypto)


def test_backend_api_edit_rollback_and_hop_revision(tmp_path, crypto, monkeypatch):
    from fastapi.testclient import TestClient
    from test_smoke import BEARER, build

    from wgoctopus_orch.models import NodeRevision

    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        hop = service.create_node(s, 'hop', '192.0.2.1', 'root', kind='hop',
                                  hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
        backend = service.create_node(s, 'backend', '192.0.2.10', 'root', crypto=crypto)
        instance = service.create_instance(s, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
        service.place(s, instance.id, backend.id, crypto=crypto)
        service.create_hop_link(s, hop.id, instance.id, crypto=crypto)
        hid, nid = hop.id, backend.id
        revision = s.get(NodeRevision, hid).desired_revision
    with TestClient(app) as client:
        path = f'/v1/nodes/{nid}'
        links_path = f'/v1/hops/{hid}/links'
        assert client.get(path, headers=BEARER).json()['backend_ip_source'] == 'ssh_host'
        response = client.patch(path, json={'ssh_host': 'node.example'}, headers=BEARER)
        assert response.status_code == 422, response.text
        assert client.get(path, headers=BEARER).json()['ssh_host'] == '192.0.2.10'
        assert client.patch(path, json={'ssh_host': '192.0.2.11'}, headers=BEARER).status_code == 200
        assert client.get(links_path, headers=BEARER).json()[0]['backend_ip'] == '192.0.2.11'
        with sessions() as s:
            assert s.get(NodeRevision, hid).desired_revision > revision
        assert client.patch(path, json={'backend_ip': '192.0.2.12'}, headers=BEARER).status_code == 200
        response = client.patch(path, json={'ssh_host': 'node.example'}, headers=BEARER)
        assert response.status_code == 422
        node = client.get(path, headers=BEARER).json()
        assert node['ssh_host'] == '192.0.2.11'
        assert node['backend_ip'] == '192.0.2.12'
        assert client.get(links_path, headers=BEARER).json()[0]['backend_ip'] == '192.0.2.12'
        response = client.patch(path, json={'backend_ip': None, 'ssh_host': 'node.example'}, headers=BEARER)
        assert response.status_code == 422
        assert client.get(path, headers=BEARER).json()['backend_ip'] == '192.0.2.12'
        assert client.patch(path, json={'backend_ip': None, 'ssh_host': '192.0.2.13'}, headers=BEARER).status_code == 200
        assert client.get(links_path, headers=BEARER).json()[0]['backend_ip_source'] == 'ssh_host'
        response = client.patch(f'/v1/nodes/{hid}', json={'hop_ip': '192.0.2.13'}, headers=BEARER)
        assert response.status_code == 422
        assert client.get(f'/v1/nodes/{hid}', headers=BEARER).json()['hop_ip'] == '192.0.2.1'
    engine.dispose()


def test_failover_skips_missing_backend(session, crypto):
    from wgoctopus_orch.failover import pick_candidate

    hop = service.create_node(session, 'hop', '192.0.2.1', 'root', kind='hop',
                              hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
    node = service.create_node(session, 'backend', '192.0.2.10', 'root', crypto=crypto)
    bad = service.create_node(session, 'bad', 'node.example', 'root', crypto=crypto)
    good = service.create_node(session, 'good', '192.0.2.11', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    service.create_hop_link(session, hop.id, instance.id, crypto=crypto)
    service.place(session, instance.id, bad.id, role='standby', weight=10, crypto=crypto)
    service.place(session, instance.id, good.id, role='standby', crypto=crypto)
    statuses = {n.id: 'IN_SYNC' for n in (bad, good)}
    scrapes = {n.id: SimpleNamespace(ok=True, interfaces={'wg0': {'up': True}}) for n in (bad, good)}
    assert pick_candidate(session, instance.id, node.id, statuses, scrapes) == good.id
    bad.backend_ip = '192.0.2.12'
    assert pick_candidate(session, instance.id, node.id, statuses, scrapes) == bad.id


def test_backend_ui_render_and_clear(tmp_path, crypto, monkeypatch):
    from fastapi.testclient import TestClient
    from test_smoke import BEARER, PW, build, csrf_of, login

    from wgoctopus_orch import webauth

    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, 'admin', PW, 'admin')
        hop = service.create_node(s, 'hop', '192.0.2.1', 'root', kind='hop',
                                  hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
        backend = service.create_node(s, 'backend', '192.0.2.10', 'root',
                                      backend_ip='192.0.2.12', crypto=crypto)
        instance = service.create_instance(s, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
        service.place(s, instance.id, backend.id, crypto=crypto)
        service.create_hop_link(s, hop.id, instance.id, crypto=crypto)
        nid, iid = backend.id, instance.id
    with TestClient(app, follow_redirects=False) as client:
        login(client)
        page = client.get(f'/ui/nodes/{nid}')
        assert page.status_code == 200 and 'name='+chr(34)+'backend_ip'+chr(34) in page.text
        assert 'Effective backend' in page.text and '192.0.2.12' in page.text
        for path in (f'/ui/instances/{iid}', '/ui/failover'):
            page = client.get(path)
            assert page.status_code == 200, page.text
            assert 'Hop forwarding readiness' in page.text and '192.0.2.12' in page.text
        response = client.post(f'/ui/nodes/{nid}/edit', data={
            '_csrf': csrf_of(client)['X-CSRF-Token'], 'backend_ip': ''})
        assert response.status_code == 303, response.text
        node = client.get(f'/v1/nodes/{nid}', headers=BEARER).json()
        assert node['backend_ip'] is None and node['backend_ip_source'] == 'ssh_host'
        assert node['backend_ip_effective'] == '192.0.2.10'
    engine.dispose()
