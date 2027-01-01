import json
from datetime import UTC, datetime, timedelta

import pytest
from jinja2 import Environment
from sqlalchemy import delete

from wgoctopus_orch import service
from wgoctopus_orch.models import Node, NodeObserved, NodeRevision, Placement
from wgoctopus_orch.topology import TopologyProbeObservation, build_topology_snapshot

NOW = datetime(2026, 12, 12, 12, tzinfo=UTC)


@pytest.fixture
def topology(session, crypto):
    a = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    b = service.create_instance(session, 'wg1', 12001, '10.0.1.1/24', crypto=crypto)
    shared = service.create_node(session, 'shared', '192.0.2.10', 'secret-user', crypto=crypto)
    other = service.create_node(session, 'other', '192.0.2.11', 'root', crypto=crypto)
    h1 = service.create_node(session, 'hop1', '192.0.2.1', 'root', kind='hop',
                             hop_ip='192.0.2.1', wan_interface='eth0', crypto=crypto)
    h2 = service.create_node(session, 'hop2', '192.0.2.2', 'root', kind='hop',
                             hop_ip='192.0.2.2', wan_interface='eth0', crypto=crypto)
    service.place(session, a.id, shared.id, crypto=crypto)
    service.place(session, b.id, other.id, crypto=crypto)
    service.place(session, b.id, shared.id, role='standby', crypto=crypto)
    service.create_hop_link(session, h1.id, a.id, crypto=crypto)
    service.create_hop_link(session, h2.id, a.id, crypto=crypto)
    a.endpoint_host = h1.hop_ip
    b.endpoint_host = other.ssh_host
    session.flush()
    return a, b, shared, other, h1, h2


def snapshot(session, **kwargs):
    return build_topology_snapshot(session, actor_role='viewer', now=NOW, **kwargs)


def data(result, kind):
    return [e['data'] for e in result['elements'] if e['data']['kind'] == kind]


def test_shared_roles_parallel_ingress_and_direct_path(session, topology):
    a, b, shared, other, h1, h2 = topology
    result = snapshot(session)
    assert len(result['instances']) == 2
    assert len(data(result, 'clients')) == len(data(result, 'endpoint')) == 2
    assert len(data(result, 'physical')) == 4
    assert len({e['data']['id'] for e in result['elements']}) == len(result['elements'])
    assert result['instances'][0]['placements'] == [
        {'node_id': shared.id, 'role': 'active', 'selected_active': True}]
    assert {'node_id': shared.id, 'role': 'standby', 'selected_active': False} in (
        result['instances'][1]['placements'])
    assert {(e['source'], e['target'], e['instance_id']) for e in data(result, 'ingress')} == {
        (f'node:{h1.id}', f'node:{shared.id}', a.id),
        (f'node:{h2.id}', f'node:{shared.id}', a.id)}
    targets = data(result, 'endpoint_target')
    assert {(e['source'], e['target']) for e in targets} == {
        (f'endpoint:{a.id}', f'node:{h1.id}'), (f'endpoint:{a.id}', f'node:{h2.id}'), (f'endpoint:{b.id}', f'node:{other.id}')}
    assert all(r['configuration']['ready'] for r in result['instances'][0]['ingress_routes'])
    assert all(r['probe']['state'] == 'unknown' for r in result['instances'][0]['ingress_routes'])
    assert json.loads(json.dumps(result)) == result


@pytest.mark.parametrize('endpoint', ['external.example', '192.0.2.1:12345', '<script>'])
def test_unresolved_endpoints_do_not_invent_routes(session, topology, endpoint):
    a, b, *_ = topology
    a.endpoint_host = b.endpoint_host = endpoint
    result = snapshot(session)
    assert len(data(result, 'endpoint_target')) == 3
    assert all(i['endpoint_resolution'] == 'configured' for i in result['instances'])


@pytest.mark.parametrize('role', ['user', '', 'invalid'])
def test_unauthorized_before_any_query(role):
    class NoDatabase:
        def scalars(self, *args):
            pytest.fail('unauthorized caller queried database')

    with pytest.raises(PermissionError):
        build_topology_snapshot(NoDatabase(), actor_role=role)


@pytest.mark.parametrize('role', ['admin', 'operator', 'viewer'])
def test_infrastructure_roles_see_all_instances(session, topology, role):
    assert len(build_topology_snapshot(session, actor_role=role)['instances']) == 2


def test_invalid_backend_missing_active_and_disabled_retained(session, topology):
    a, _, shared, *_ = topology
    shared.backend_ip = '127.0.0.1'
    shared.enabled = False
    result = snapshot(session)
    assert all(r['configuration'] == {'ready': False, 'reason': 'backend_ip_missing'}
               for r in result['instances'][0]['ingress_routes'])
    assert next(n for n in data(result, 'physical') if n['node_id'] == shared.id)['enabled'] is False
    session.execute(delete(Placement).where(Placement.instance_id == a.id))
    result = snapshot(session)
    assert result['instances'][0]['active_node_id'] is None
    assert all(r['configuration']['reason'] == 'no_active_placement'
               for r in result['instances'][0]['ingress_routes'])
    assert not data(result, 'ingress')


def test_backend_matches_hop_and_unconfigured_hop(session, topology):
    _, _, shared, _, h1, h2 = topology
    shared.backend_ip = h1.hop_ip
    h2.wan_interface = None
    routes = snapshot(session)['instances'][0]['ingress_routes']
    assert [r['configuration']['reason'] for r in routes] == [
        'backend_ip_matches_hop', 'hop_not_configured']


def test_removal_empty_and_no_dangling_edges(session, topology):
    _, _, shared, _, h1, _ = topology
    session.execute(delete(Node).where(Node.id.in_([shared.id, h1.id])))
    result = snapshot(session)
    ids = {e['data']['id'] for e in result['elements'] if 'source' not in e['data']}
    assert all(e['data']['source'] in ids and e['data']['target'] in ids
               for e in result['elements'] if 'source' in e['data'])
    from wgoctopus_orch.models import Instance

    session.execute(delete(Instance))
    result = snapshot(session)
    assert result['instances'] == []
    assert len(data(result, 'physical')) == 2


@pytest.mark.parametrize('state,seconds,expected,freshness', [
    ('UP', 10, 'up', 'fresh'), ('DOWN', 10, 'down', 'fresh'),
    ('UP', 181, 'unknown', 'stale'), ('DOWN', -10, 'unknown', 'stale'),
    ('IN_SYNC', 10, 'unknown', 'fresh'),
])
def test_timestamped_probe_evidence_separate_from_convergence(
    session, crypto, topology, state, seconds, expected, freshness,
):
    a, _, shared, _, h1, _ = topology
    runner = service.create_node(session, 'runner', '192.0.2.20', 'root', crypto=crypto)
    probe = service.create_probe(session, h1.id, a.id, runner.id, crypto=crypto)
    revision = session.get(NodeRevision, shared.id)
    session.merge(NodeObserved(node_id=shared.id, last_seen_at=NOW, healthy=True,
                             state='IN_SYNC', applied_revision=revision.desired_revision,
                             applied_checksum=revision.desired_checksum,
                             raw={'secret': 'raw-secret'}, last_error='error-secret'))
    session.flush()
    result = snapshot(session, probe_observations={probe.id: TopologyProbeObservation(
        state, NOW - timedelta(seconds=seconds))})
    evidence = result['instances'][0]['ingress_routes'][0]['probe']
    assert evidence == {'state': expected, 'freshness': freshness,
                        'observed_at': (NOW - timedelta(seconds=seconds)).isoformat()}
    assert next(n for n in data(result, 'physical')
                if n['node_id'] == shared.id)['configuration']['state'] == 'in_sync'
    assert snapshot(session)['instances'][0]['ingress_routes'][0]['probe']['state'] == 'unknown'
    assert 'raw-secret' not in json.dumps(result) and 'error-secret' not in json.dumps(result)
    session.get(NodeObserved, shared.id).last_seen_at = NOW - timedelta(seconds=181)
    assert next(n for n in data(snapshot(session), 'physical')
                if n['node_id'] == shared.id)['configuration']['state'] == 'unknown'


def test_no_secrets_client_data_or_html_interpretation(session, crypto, topology):
    a, _, shared, *_ = topology
    label = '<img src=x onerror=alert(1)>'
    shared.name = label
    service.add_peer(session, a.id, 'private-client-name', owner='private-owner', crypto=crypto)
    result = snapshot(session)
    encoded = json.dumps(result)
    for forbidden in ('10.0.0.', 'secret-user', 'token',
                      'private_key', 'public_key', 'private-client-name', 'private-owner',
                      'allowed_ip', 'online', 'peer_id', 'rx_bytes', 'tx_bytes'):
        assert forbidden not in encoded
    assert next(n for n in data(result, 'physical') if n['node_id'] == shared.id)['label'] == label
    template = Environment(autoescape=True).from_string('{{ label }}')
    assert '<img' not in template.render(label=label)
    # Jinja tojson is safe for the eventual HTML embedding; raw JSON is an API body.
    html = Environment(autoescape=True).from_string('{{ snapshot | tojson }}').render(snapshot=result)
    assert '<img' not in html


def test_weighted_active_selection_matches_renderer(session, topology):
    from wgoctopus_orch.renderer import active_placement

    a, _, _, other, *_ = topology
    session.add(Placement(instance_id=a.id, node_id=other.id, role='active', weight=10))
    session.flush()
    assert snapshot(session)['instances'][0]['active_node_id'] == active_placement(session, a.id).node_id


def test_instance_access_does_not_grant_global_topology(session, topology):
    from wgoctopus_orch.models import User, UserInstanceAccess

    a, *_ = topology
    user = User(username='restricted', role='user', status='enabled', web_enabled=True)
    session.add(user)
    session.flush()
    session.add(UserInstanceAccess(user_id=user.id, instance_id=a.id))
    session.flush()
    with pytest.raises(PermissionError):
        build_topology_snapshot(session, actor_role=user.role)


def test_direct_dns_without_mapping_is_unknown(session, topology):
    _, b, *_ = topology
    b.endpoint_host = 'direct.example'
    result = snapshot(session)
    assert result['instances'][1]['endpoint_resolution'] == 'configured'
    assert len([e for e in data(result, 'endpoint_target') if e['instance_id'] == b.id]) == 1
    assert all(e['forwarding'] is False for e in data(result, 'placement'))


def test_configured_endpoint_exact_and_candidate_association(session, topology):
    a, b, _, other, h1, h2 = topology
    a.endpoint_host = 'VPN.Example.TEST.'
    b.endpoint_host = 'direct.example'
    result = snapshot(session)
    assert result['schema_version'] == 2
    assert result['instances'][0]['endpoint_address'] == a.endpoint_host
    assert data(result, 'endpoint')[0]['endpoint_address'] == a.endpoint_host
    assert result['instances'][0]['candidate_node_ids'] == [h1.id, h2.id]
    assert result['instances'][1]['candidate_node_ids'] == [other.id]
    assert len(data(result, 'endpoint_target')) == 3
    assert all(e['association'] == 'configured_relation' for e in data(result, 'endpoint_target'))
    assert not data(result, 'endpoint_candidate')
    assert result['instances'][1]['direct_ingress_address'] is None


@pytest.mark.parametrize('node_snat,instance_snat,method,address,source', [
    ('198.51.100.10', '198.51.100.20', 'snat', '198.51.100.10', 'node'),
    (None, '198.51.100.20', 'snat', '198.51.100.20', 'instance'),
    ('', '', 'masquerade', None, 'default'),
    (None, None, 'masquerade', None, 'default'),
    ('not-an-ip', None, 'snat', None, 'node'),
])
def test_egress_precedence_and_unknown_dynamic_source(
    session, topology, node_snat, instance_snat, method, address, source,
):
    a, _, shared, *_ = topology
    shared.snat_ip, a.snat_ip = node_snat, instance_snat
    result = snapshot(session)
    row = result['instances'][0]
    assert row['egress'] == {
        'exit_address': address or shared.ssh_host,
        'exit_address_state': 'configured' if address else 'estimated',
        'exit_address_source': ('node_snat' if source == 'node' else 'instance_snat') if address else 'egress_ssh',
        'method': method, 'source_ip': address, 'configuration_source': source,
        'address_state': 'configured' if address else 'unknown',
        'basis': 'configuration', 'public_ip_state': 'unknown',
    }
    assert next(n for n in data(result, 'snat') if n['instance_id'] == a.id)['source_ip'] == address
    assert next(e for e in data(result, 'egress') if e['instance_id'] == a.id)['source'] == (
        f'node:{shared.id}')
    assert all(n['conceptual'] and 'state' not in n for n in data(result, 'internet')
               if 'source' not in n)


def test_addresses_are_per_instance_allowlist_not_management_inventory(session, crypto, topology):
    from wgoctopus_orch.models import NodeAddress

    _, b, shared, other, h1, h2 = topology
    shared.ssh_host = 'management.private.test'
    shared.backend_ip = '198.51.100.30'
    shared.snat_ip = '198.51.100.40'
    other.backend_ip = '198.51.100.50'
    other.ssh_host = 'management-other.private.test'
    session.add(NodeAddress(node_id=shared.id, address='198.51.100.99',
                            gateway='198.51.100.1', note='private-inventory'))
    result = snapshot(session)
    hop_row, direct_row = result['instances']
    assert {r['ingress_address'] for r in hop_row['ingress_routes']} == {h1.hop_ip, h2.hop_ip}
    assert {r['backend_address'] for r in hop_row['ingress_routes']} == {shared.backend_ip}
    assert hop_row['direct_ingress_address'] is None
    assert direct_row['direct_ingress_address'] == other.backend_ip
    assert hop_row['egress']['source_ip'] == shared.snat_ip
    assert direct_row['egress']['method'] == 'masquerade'
    encoded = json.dumps(result)
    for value in ('management.private.test',
                  '198.51.100.99', '198.51.100.1', 'private-inventory'):
        assert value not in encoded
    assert all('ingress_address' not in n and 'source_ip' not in n for n in data(result, 'physical'))
    assert all(e['source'] != f'node:{shared.id}' for e in data(result, 'egress')
               if e['instance_id'] == b.id)


def test_missing_active_has_no_fabricated_egress_or_standby_traffic(session, topology):
    a, _, _, other, *_ = topology
    session.execute(delete(Placement).where(Placement.instance_id == a.id))
    session.add(Placement(instance_id=a.id, node_id=other.id, role='standby'))
    result = snapshot(session)
    row = result['instances'][0]
    assert row['egress']['method'] == 'unknown'
    assert row['egress']['source_ip'] is None
    assert row['snat_id'] is row['internet_id'] is None
    assert not [e for e in data(result, 'egress') if e['instance_id'] == a.id]
    assert not [e for e in data(result, 'ingress') if e['instance_id'] == a.id]
    assert all(e['forwarding'] is False for e in data(result, 'placement'))


def test_explicit_endpoint_port_preserved_and_invalid_value_omitted(session, topology):
    a, b, _, _, h1, _ = topology
    a.endpoint_host = f'{h1.hop_ip}:{a.listen_port}'
    b.endpoint_host = '<script>'
    result = snapshot(session)
    assert result['instances'][0]['endpoint_address'] == a.endpoint_host
    assert result['instances'][0]['endpoint_resolution'] == 'configured'
    assert result['instances'][1]['endpoint_address'] is None


def test_snat_contract_matches_renderer_without_serializing_rendered_secrets(session, crypto, topology):
    from wgoctopus_orch.renderer import render_node_state

    a, b, shared, other, *_ = topology
    shared.snat_ip = '198.51.100.40'
    a.snat_ip = '198.51.100.41'
    b.snat_ip = '198.51.100.42'
    for row in snapshot(session)['instances']:
        node_id = row['active_node_id']
        rendered = render_node_state(session, node_id, crypto)
        interface = next(i for i in rendered['interfaces'] if i['name'] == row['label'])
        assert row['egress']['source_ip'] == interface.get('snat_ip')
    shared.snat_ip = other.snat_ip = a.snat_ip = b.snat_ip = None
    assert all(row['egress']['source_ip'] is None for row in snapshot(session)['instances'])
    assert all('snat_ip' not in interface
               for node in (shared, other)
               for interface in render_node_state(session, node.id, crypto)['interfaces'])


def test_snapshot_never_resolves_dns_or_connects(session, topology, monkeypatch):
    import socket

    def forbidden(*args, **kwargs):
        pytest.fail('topology attempted network access')

    monkeypatch.setattr(socket, 'getaddrinfo', forbidden)
    monkeypatch.setattr(socket, 'create_connection', forbidden)
    a, b, *_ = topology
    a.endpoint_host = b.endpoint_host = 'unresolved.example'
    assert all(row['endpoint_resolution'] == 'configured' for row in snapshot(session)['instances'])


def test_blank_endpoint_fallback_selection(session, topology):
    a, b, shared, other, h1, h2 = topology
    a.endpoint_host = b.endpoint_host = None
    h1.ssh_host, h2.ssh_host = 'first.example', 'second.example'
    other.ssh_host = '2001:db8::1'
    result = snapshot(session)
    hop, direct = result['instances']
    assert (hop['endpoint_source'], hop['endpoint_address'], hop['endpoint_display']) == (
        'hop_ssh', 'first.example', 'first.example:12000')
    assert (direct['endpoint_source'], direct['endpoint_display']) == (
        'placement_ssh', '[2001:db8::1]:12001')
    targets = data(result, 'endpoint_target')
    assert {(e['instance_id'], e['target'], e['association']) for e in targets} == {
        (a.id, f'node:{h1.id}', 'configured_relation'),
        (a.id, f'node:{h2.id}', 'configured_relation'),
        (b.id, f'node:{other.id}', 'configured_relation')}
    assert 'second.example' not in json.dumps(result)
    assert result['instances'][0]['egress']['exit_address'] == shared.ssh_host
    assert all(e['basis'] == 'configuration' for e in targets)


def test_invalid_fallback_and_standby_not_selected(session, topology):
    a, b, _, other, h1, h2 = topology
    a.endpoint_host = b.endpoint_host = ''
    h1.ssh_host, h2.ssh_host = 'invalid host', 'valid.example'
    other.ssh_host = '-'
    result = snapshot(session)
    assert result['instances'][0]['endpoint_address'] == 'valid.example'
    assert result['instances'][1]['endpoint_source'] == 'unknown'
    session.execute(delete(Placement).where(Placement.instance_id == b.id, Placement.node_id == other.id))
    assert snapshot(session)['instances'][1]['endpoint_source'] == 'unknown'
    assert snapshot(session)['instances'][1]['egress']['exit_address'] is None


def test_unassigned_inventory_includes_unlinked_nodes(session, crypto, topology):
    _, _, shared, other, h1, h2 = topology
    unused = service.create_node(session, 'unused', 'secret.unused.example', 'root', crypto=crypto)
    unused_hop = service.create_node(session, 'unused-hop', 'secret.hop.example', 'root',
                                     kind='hop', crypto=crypto)
    result = snapshot(session)
    physical = {n['node_id']: n for n in data(result, 'physical')}
    assert physical[unused.id]['globally_unassigned']
    assert physical[unused_hop.id]['globally_unassigned']
    assert all(not physical[n.id]['globally_unassigned'] for n in (shared, other, h1, h2))
    assert 'secret.unused.example' not in json.dumps(result)
    assert 'secret.hop.example' not in json.dumps(result)


@pytest.mark.parametrize('address,display', [
    ('vpn.example', 'vpn.example:12000'),
    ('vpn.example:444', 'vpn.example:444'),
    ('2001:db8::1', '[2001:db8::1]:12000'),
])
def test_configured_endpoint_display_and_source(session, topology, address, display):
    a, *_ = topology
    a.endpoint_host = address
    row = snapshot(session)['instances'][0]
    assert row['endpoint_address'] == address
    assert row['endpoint_display'] == display
    assert row['endpoint_source'] == 'configured'


def test_shared_hop_relations_are_instance_scoped(session, crypto, topology):
    a, b, _, other, h1, h2 = topology
    a.endpoint_host = 'unrelated.example'
    b.endpoint_host = '203.0.113.200'
    service.create_hop_link(session, h1.id, b.id, crypto=crypto)
    result = snapshot(session)
    assert {(e['instance_id'], e['target']) for e in data(result, 'endpoint_target')} == {
        (a.id, f'node:{h1.id}'), (a.id, f'node:{h2.id}'), (b.id, f'node:{h1.id}')}
    assert not any(e['instance_id'] == b.id and e['target'] == f'node:{other.id}'
                   for e in data(result, 'endpoint_target'))


@pytest.mark.parametrize('host,expected', [
    ('exit.example', 'exit.example'), ('2001:db8::10', '2001:db8::10'),
    ('invalid host', None), ('-', None), ('example.com:22', None), ('', None),
])
def test_exit_estimate_validates_host_without_resolving(session, topology, host, expected):
    a, _, shared, *_ = topology
    a.snat_ip = shared.snat_ip = None
    shared.ssh_host = host
    egress = snapshot(session)['instances'][0]['egress']
    assert egress['exit_address'] == expected
    assert egress['exit_address_state'] == ('estimated' if expected else 'unknown')
    assert egress['exit_address_source'] == ('egress_ssh' if expected else None)


def test_invalid_node_snat_does_not_use_instance_override(session, topology):
    a, _, shared, *_ = topology
    shared.snat_ip, a.snat_ip, shared.ssh_host = 'invalid', '198.51.100.55', 'exit.example'
    egress = snapshot(session)['instances'][0]['egress']
    assert egress['exit_address'] == 'exit.example'
    assert egress['exit_address_state'] == 'estimated'
    assert egress['configuration_source'] == 'node'
    assert egress['source_ip'] is None


def test_missing_placement_and_links_have_unknown_association(session, topology):
    from wgoctopus_orch.models import HopLink

    a, *_ = topology
    session.execute(delete(HopLink).where(HopLink.instance_id == a.id))
    session.execute(delete(Placement).where(Placement.instance_id == a.id))
    result = snapshot(session)
    assert result['instances'][0]['endpoint_resolution'] == 'unknown'
    assert result['instances'][0]['candidate_node_ids'] == []
    assert not [e for e in data(result, 'endpoint_target') if e['instance_id'] == a.id]
    assert not [e for e in data(result, 'endpoint_candidate') if e['instance_id'] == a.id]


@pytest.mark.parametrize('checksum,quarantined,expected', [
    (None, False, 'in_sync'),
    ('different-agent-checksum', False, 'in_sync'),
    (None, True, 'pending'),
])
def test_convergence_uses_revision_not_checksum(session, topology, checksum, quarantined, expected):
    _, _, node, *_ = topology
    revision = session.get(NodeRevision, node.id)
    session.merge(NodeObserved(
        node_id=node.id, last_seen_at=NOW, healthy=True,
        applied_revision=revision.desired_revision, applied_checksum=checksum,
        quarantine_node_revision=revision.desired_revision + 1 if quarantined else None,
    ))
    session.flush()
    physical = data(snapshot(session), 'physical')
    assert next(n for n in physical if n['node_id'] == node.id)['configuration']['state'] == expected
