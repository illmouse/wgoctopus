import asyncio
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import Event

import pytest
from test_provision_cleanup_runner import setup  # noqa: F401

from wgoctopus_orch import provision_addresses, service
from wgoctopus_orch.models import NodeAddress, ProvisionJob
from wgoctopus_orch.provision import ExecResult, ProvisionError, Step


@pytest.mark.parametrize('interruption', ['failure', 'cancel'])
def test_interrupted_remote_write_keeps_reservation(setup, monkeypatch, interruption):  # noqa: F811
    factory, runner, ssh, node_id = setup
    runner.steps = [Step('addresses', provision_addresses.addresses)]
    with factory.begin() as s:
        s.add(NodeAddress(node_id=node_id, address='192.0.2.10', interface='eth0', prefix_len=24))
    async def scan(ex):
        return []
    async def manager(ex):
        return None
    async def remote_write(command, **kwargs):
        assert command.startswith('ip addr add')
        with factory() as s:
            assert s.get(ProvisionJob, job_id).network_mutation_intent['plan'] == {'eth0': ['192.0.2.10/24']}
        if interruption == 'cancel':
            raise asyncio.CancelledError()
        raise OSError('connection lost after remote write')
    monkeypatch.setattr(provision_addresses, 'scan', scan)
    monkeypatch.setattr(provision_addresses, 'detect_manager', manager)
    monkeypatch.setattr(ssh, 'run', remote_write)
    job_id = runner.create_job(node_id)
    try:
        asyncio.run(runner.run_job(job_id))
    except asyncio.CancelledError:
        pass
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        assert job.state in ('failed', 'cancelled')
        assert job.network_mutation_intent is not None
    with factory.begin() as s, pytest.raises(service.AddressConflict, match='operator recovery'):
        service.add_node_address(s, node_id, {'address': '192.0.2.11'})
    with pytest.raises(ProvisionError, match='operator recovery'):
        runner.create_job(node_id)


def test_sqlite_edit_serializes_with_intent_commit(setup):  # noqa: F811
    factory, runner, _ssh, node_id = setup
    job_id = runner.create_job(node_id)
    entered = Event()
    def edit():
        entered.set()
        with factory.begin() as s:
            service.add_node_address(s, node_id, {'address': '192.0.2.11'})
    with ThreadPoolExecutor(max_workers=1) as pool:
        with factory.begin() as s:
            s.connection().exec_driver_sql('BEGIN IMMEDIATE')
            job = s.get(ProvisionJob, job_id)
            job.network_mutation_intent = {'plan': {'eth0': ['192.0.2.10/24']}, 'manager': None}
            job.state = 'failed'
            s.flush()
            future = pool.submit(edit)
            assert entered.wait(5)
            with pytest.raises(TimeoutError):
                future.result(timeout=0.2)
        with pytest.raises(service.AddressConflict, match='operator recovery'):
            future.result(timeout=5)


def test_successful_write_clears_intent_atomically(setup, monkeypatch):  # noqa: F811
    factory, runner, ssh, node_id = setup
    runner.steps = [Step('addresses', provision_addresses.addresses)]
    with factory.begin() as s:
        s.add(NodeAddress(node_id=node_id, address='192.0.2.10', interface='eth0', prefix_len=24))
    scans = iter([[], [{'address': '192.0.2.10', 'iface': 'eth0', 'prefix': 24,
                        'family': 'inet', 'dynamic': False, 'scope': 'global'}]])
    async def scan(ex):
        return next(scans)
    async def manager(ex):
        return None
    async def write(command, **kwargs):
        return ExecResult(0, '', '')
    monkeypatch.setattr(provision_addresses, 'scan', scan)
    monkeypatch.setattr(provision_addresses, 'detect_manager', manager)
    monkeypatch.setattr(ssh, 'run', write)
    job_id = runner.create_job(node_id)
    asyncio.run(runner.run_job(job_id))
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        assert job.state == 'succeeded', job.error
        assert job.network_mutation_intent is None
        assert s.query(NodeAddress).filter_by(node_id=node_id).one().state == 'added'


@pytest.mark.parametrize('manager_name', ['netplan', 'networkd', 'ifupdown', 'networkmanager'])
def test_interrupted_persistent_write_keeps_reservation(setup, monkeypatch, manager_name):  # noqa: F811
    factory, runner, _ssh, node_id = setup
    runner.steps = [Step('addresses', provision_addresses.addresses)]
    with factory.begin() as s:
        s.add(NodeAddress(node_id=node_id, address='192.0.2.10', interface='eth0', prefix_len=24))
    async def scan(ex):
        return []
    async def manager(ex):
        return manager_name
    async def partial_write(ex, plan, warn):
        with factory() as s:
            assert s.get(ProvisionJob, job_id).network_mutation_intent == {'plan': plan, 'manager': manager_name}
        raise OSError('connection lost after persistent write')
    monkeypatch.setattr(provision_addresses, 'scan', scan)
    monkeypatch.setattr(provision_addresses, 'detect_manager', manager)
    monkeypatch.setitem(provision_addresses.PERSIST, manager_name, partial_write)
    job_id = runner.create_job(node_id)
    asyncio.run(runner.run_job(job_id))
    with factory() as s:
        assert s.get(ProvisionJob, job_id).network_mutation_intent is not None
    with factory.begin() as s, pytest.raises(service.AddressConflict, match='operator recovery'):
        service.add_node_address(s, node_id, {'address': '192.0.2.11'})


def test_post_write_database_failure_keeps_intent(setup, monkeypatch):  # noqa: F811
    factory, runner, ssh, node_id = setup
    runner.steps = [Step('addresses', provision_addresses.addresses)]
    with factory.begin() as s:
        s.add(NodeAddress(node_id=node_id, address='192.0.2.10', interface='eth0', prefix_len=24))
    scans = iter([[], [{'address': '192.0.2.10', 'iface': 'eth0', 'prefix': 24,
                        'family': 'inet', 'dynamic': False, 'scope': 'global'}]])
    async def scan(ex):
        return next(scans)
    async def manager(ex):
        return None
    async def write(command, **kwargs):
        return ExecResult(0, '', '')
    def fail_save(*args, **kwargs):
        raise OSError('database unavailable')
    monkeypatch.setattr(provision_addresses, 'scan', scan)
    monkeypatch.setattr(provision_addresses, 'detect_manager', manager)
    monkeypatch.setattr(ssh, 'run', write)
    monkeypatch.setattr(provision_addresses, '_save', fail_save)
    job_id = runner.create_job(node_id)
    asyncio.run(runner.run_job(job_id))
    with factory() as s:
        assert s.get(ProvisionJob, job_id).network_mutation_intent is not None


def test_migration_reserves_legacy_interrupted_writes(tmp_path):
    from pathlib import Path

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text

    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / 'alembic.ini'))
    config.set_main_option('script_location', str(root / 'migrations'))
    url = f"sqlite:///{tmp_path / 'old.db'}"
    config.set_main_option('sqlalchemy.url', url)
    command.upgrade(config, '0039_provision_preflight')
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO nodes (id, name, ssh_host, ssh_port, ssh_user, mgmt_mode, agent_port, agent_token_enc, protected, enabled, pinned, created_at) VALUES (1, 'legacy', 'example.invalid', 22, 'root', 'push', 18080, 'token', 0, 1, 0, CURRENT_TIMESTAMP)"))
        conn.execute(text("INSERT INTO provision_jobs (id, node_id, state, options, created_at) VALUES (1, 1, 'cancelled', '{}', CURRENT_TIMESTAMP), (2, 1, 'succeeded', '{}', CURRENT_TIMESTAMP)"))
        conn.execute(text("INSERT INTO provision_steps (job_id, seq, name, state, log) VALUES (1, 0, 'addresses', 'failed', ''), (2, 0, 'addresses', 'ok', '')"))
    command.upgrade(config, 'head')
    with engine.connect() as conn:
        assert conn.execute(text('SELECT id FROM provision_jobs WHERE network_mutation_intent IS NOT NULL')).scalars().all() == [1]
    with pytest.raises(RuntimeError, match='must not be discarded'):
        command.downgrade(config, '0039_provision_preflight')
    engine.dispose()
