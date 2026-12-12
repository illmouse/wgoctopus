import pytest
from fastapi.testclient import TestClient
from test_smoke import BEARER, build

from wgoctopus_orch import service
from wgoctopus_orch.awgparams import generate_obfuscation, validate_obfuscation


@pytest.mark.parametrize('version', ['2.0', '3.0', '3.1'])
def test_disable_h_uses_scalar_standard_headers(version):
    values = generate_obfuscation(version=version, disable_h=True)
    assert {key: values[key] for key in ('h1', 'h2', 'h3', 'h4')} == {
        'h1': '1', 'h2': '2', 'h3': '3', 'h4': '4'}
    validate_obfuscation(values, version=version)


def test_linked_hop_dns_create_edit_and_literal_ip_guard(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        hop = service.create_node(s, 'hop', '192.0.2.1', 'root', kind='hop',
                                  hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
        instance = service.create_instance(s, 'wg0', 51820, '10.87.0.1/24',
                                           endpoint_host='vpn.example.org', crypto=crypto)
        service.create_hop_link(s, hop.id, instance.id, crypto=crypto)
        ident = instance.id
        assert service.check_endpoint_host(s, ident, 'vpn.example.org:443') == 'vpn.example.org:443'
        assert service.check_endpoint_host(s, ident, '192.0.2.1') == '192.0.2.1'
        assert service.check_endpoint_host(s, ident, '192.0.2.1:443') == '192.0.2.1:443'
        assert service.check_endpoint_host(s, ident, None) is None
        with pytest.raises(ValueError, match='literal IP must be the hop IP'):
            service.check_endpoint_host(s, ident, '192.0.2.99')
    with TestClient(app) as client:
        path = f'/v1/instances/{ident}'
        for host in ['changed.example.net', 'changed.example.net:443', '192.0.2.1']:
            response = client.patch(path, headers=BEARER, json={'endpoint_host': host})
            assert response.status_code == 200, response.text
            assert client.get(path, headers=BEARER).json()['endpoint_host'] == host
        for host in ['192.0.2.99', '192.0.2.99:443', 'https://vpn.example.org', 'bad host']:
            response = client.patch(path, headers=BEARER, json={'endpoint_host': host})
            assert response.status_code == 422, response.text
            assert client.get(path, headers=BEARER).json()['endpoint_host'] == '192.0.2.1'
    engine.dispose()
