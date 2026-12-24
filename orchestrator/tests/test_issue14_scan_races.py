from types import SimpleNamespace

import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Node, NodeAddress
from wgoctopus_orch.provision import ProvisionError
from wgoctopus_orch.provision_addresses import _rows, _save


@pytest.mark.parametrize('change', ['edit', 'delete'])
def test_scan_rejects_stale_results_atomically(session, change):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='scan-race', ssh_host='host', ssh_user='root',
                    mgmt_mode='push', agent_token_enc='token')
        s.add(node)
        s.flush()
        first = NodeAddress(node_id=node.id, address='192.0.2.1')
        second = NodeAddress(node_id=node.id, address='192.0.2.2')
        s.add_all([first, second])
        s.flush()
        node_id, first_id, second_id = node.id, first.id, second.id
    snapshot = _rows(factory, node_id)
    with factory.begin() as s:
        row = s.get(NodeAddress, second_id)
        if change == 'edit':
            row.interface = 'eth9'
        else:
            s.delete(row)
    with pytest.raises(ProvisionError, match='changed during scan'):
        _save(factory, {first_id: {'state': 'present'}, second_id: {'state': 'present', 'interface': 'eth0'}},
              expected={row['id']: row for row in snapshot})
    with factory() as s:
        assert s.get(NodeAddress, first_id).state == 'unknown'
        row = s.get(NodeAddress, second_id)
        if change == 'edit':
            assert row.interface == 'eth9'
            assert row.state == 'unknown'
        else:
            assert row is None


@pytest.mark.asyncio
async def test_active_job_blocks_address_edit_before_remote_mutation(session, monkeypatch):
    import asyncio
    from types import SimpleNamespace

    from wgoctopus_orch import provision_addresses, service
    from wgoctopus_orch.models import ProvisionJob

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='network-reservation', ssh_host='host', ssh_user='root',
                    mgmt_mode='push', agent_token_enc='token')
        s.add(node)
        s.flush()
        row = NodeAddress(node_id=node.id, address='192.0.2.8', interface='eth0', prefix_len=24)
        s.add_all([row, ProvisionJob(node_id=node.id, state='running', options={})])
        s.flush()
        node_id, address_id = node.id, row.id
    paused, resume = asyncio.Event(), asyncio.Event()
    commands = []

    async def scan(ex):
        return []

    async def detect(ex):
        paused.set()
        await resume.wait()

    class Executor:
        async def run(self, command, **kwargs):
            commands.append(command)
            return SimpleNamespace(rc=0, out='', err='')

    monkeypatch.setattr(provision_addresses, 'scan', scan)
    monkeypatch.setattr(provision_addresses, 'detect_manager', detect)
    ctx = SimpleNamespace(node=SimpleNamespace(id=node_id, ssh_host='host'),
                          session_factory=factory, executor=Executor(), log=lambda message: None)
    task = asyncio.create_task(provision_addresses.addresses(ctx))
    await paused.wait()
    with factory.begin() as s, pytest.raises(service.AddressConflict, match='provisioning is active'):
        service.update_node_address(s, node_id, address_id, {'interface': 'eth9'})
    assert commands == []
    resume.set()
    with pytest.raises(ProvisionError, match='still absent'):
        await task
    assert any('dev eth0' in command for command in commands)


@pytest.mark.asyncio
async def test_manual_scan_cannot_write_during_active_job(session, monkeypatch):
    from types import SimpleNamespace

    from wgoctopus_orch import provision_addresses, service
    from wgoctopus_orch.models import ProvisionJob

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='scan-active', ssh_host='host', ssh_user='root',
                    mgmt_mode='push', agent_token_enc='token')
        s.add(node)
        s.flush()
        s.add_all([NodeAddress(node_id=node.id, address='192.0.2.9'),
                   ProvisionJob(node_id=node.id, state='running', options={})])
        node_id = node.id

    async def scan(ex):
        return []

    monkeypatch.setattr(provision_addresses, 'scan', scan)
    with pytest.raises(service.AddressConflict, match='provisioning is active'):
        await provision_addresses.scan_node(None, SimpleNamespace(id=node_id), factory)


@pytest.mark.asyncio
async def test_hop_scan_does_not_overwrite_concurrent_edit(session, monkeypatch):
    from types import SimpleNamespace

    from wgoctopus_orch import provision_addresses

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='hop-race', kind='hop', ssh_host='192.0.2.1', ssh_user='root',
                    mgmt_mode='push', agent_token_enc='token')
        s.add(node)
        s.flush()
        node_id = node.id
    snapshot = SimpleNamespace(id=node_id, kind='hop', ssh_host='192.0.2.1',
                               wan_interface=None, hop_ip=None)

    async def scan(ex):
        with factory.begin() as s:
            s.get(Node, node_id).wan_interface = 'eth9'
        return [{'address': '192.0.2.1', 'family': 'inet', 'iface': 'eth0', 'scope': 'global'}]

    monkeypatch.setattr(provision_addresses, 'scan', scan)
    ctx = SimpleNamespace(node=snapshot, session_factory=factory, executor=None, log=lambda message: None)
    with pytest.raises(ProvisionError, match='hop network configuration changed'):
        await provision_addresses.hop_network(ctx)
    with factory() as s:
        assert s.get(Node, node_id).wan_interface == 'eth9'
        assert s.get(Node, node_id).hop_ip is None


@pytest.mark.asyncio
@pytest.mark.parametrize('change', ['host', 'add', 'empty_add'])
async def test_manual_scan_rejects_changed_target_or_membership(session, monkeypatch, change):
    from wgoctopus_orch import provision_addresses

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='manual-scan-target', ssh_host='old-host', ssh_user='root',
                    mgmt_mode='push', agent_token_enc='token')
        s.add(node)
        s.flush()
        if change != 'empty_add':
            s.add(NodeAddress(node_id=node.id, address='192.0.2.1'))
        s.flush()
        node_id = node.id
        snapshot = SimpleNamespace(**{key: getattr(node, key) for key in (
            'id', 'ssh_host', 'ssh_port', 'ssh_user', 'mgmt_mode',
            'ssh_private_key_enc', 'ssh_public_key', 'ssh_password_enc')})

    async def scan(ex):
        with factory.begin() as s:
            if change == 'host':
                s.get(Node, node_id).ssh_host = 'new-host'
            else:
                s.add(NodeAddress(node_id=node_id, address='192.0.2.2'))
        return []

    monkeypatch.setattr(provision_addresses, 'scan', scan)
    with pytest.raises(ProvisionError, match='changed during scan'):
        await provision_addresses.scan_node(None, snapshot, factory)
    with factory() as s:
        assert all(row.state == 'unknown' for row in s.query(NodeAddress).filter_by(node_id=node_id))


@pytest.mark.parametrize('operation', ['add', 'delete'])
def test_active_job_blocks_address_membership_changes(session, operation):
    from wgoctopus_orch import service
    from wgoctopus_orch.models import ProvisionJob

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='membership-reservation', ssh_host='host', ssh_user='root',
                    mgmt_mode='push', agent_token_enc='token')
        s.add(node)
        s.flush()
        row = NodeAddress(node_id=node.id, address='192.0.2.10')
        s.add_all([row, ProvisionJob(node_id=node.id, state='queued', options={})])
        s.flush()
        node_id, address_id = node.id, row.id
    with factory.begin() as s, pytest.raises(service.AddressConflict, match='provisioning is active'):
        if operation == 'add':
            service.add_node_address(s, node_id, {'address': '192.0.2.11'})
        else:
            service.delete_node_address(s, node_id, address_id)
