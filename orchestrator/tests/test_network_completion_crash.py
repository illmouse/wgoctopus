import asyncio

import pytest
from test_provision_cleanup_runner import setup  # noqa: F401

from wgoctopus_orch import provision_addresses
from wgoctopus_orch.models import NodeAddress, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ExecResult, Step


class SimulatedCrash(BaseException):
    pass


@pytest.mark.parametrize('boundary', ['before_commit', 'after_commit'])
def test_network_completion_crash_boundary(setup, monkeypatch, boundary):  # noqa: F811
    factory, runner, ssh, node_id = setup
    runner.steps = [Step('addresses', provision_addresses.addresses)]
    with factory.begin() as session:
        session.add(NodeAddress(node_id=node_id, address='192.0.2.10', interface='eth0', prefix_len=24))
    scans = iter([[], [{'address': '192.0.2.10', 'iface': 'eth0', 'prefix': 24,
                        'family': 'inet', 'dynamic': False, 'scope': 'global'}]])

    async def scan(executor):
        return next(scans)

    async def manager(executor):
        return None

    async def write(command, **kwargs):
        return ExecResult(0, '', '')

    original_save = provision_addresses._save

    def interrupted_save(factory, updates, checkpoint, **kwargs):
        if boundary == 'before_commit':
            original_checkpoint = checkpoint

            def checkpoint(session, apply):
                original_checkpoint(session, apply)
                session.flush()
                raise SimulatedCrash()

        original_save(factory, updates, checkpoint, **kwargs)
        raise SimulatedCrash()

    monkeypatch.setattr(provision_addresses, 'scan', scan)
    monkeypatch.setattr(provision_addresses, 'detect_manager', manager)
    monkeypatch.setattr(ssh, 'run', write)
    monkeypatch.setattr(provision_addresses, '_save', interrupted_save)
    job_id = runner.create_job(node_id)
    with pytest.raises(SimulatedCrash):
        asyncio.run(runner.run_job(job_id))

    with factory() as session:
        job = session.get(ProvisionJob, job_id)
        step = session.query(ProvisionStep).filter_by(job_id=job_id, seq=0).one()
        address = session.query(NodeAddress).filter_by(node_id=node_id).one()
        if boundary == 'before_commit':
            assert job.network_mutation_intent is not None
            assert step.state == 'running'
            assert address.state != 'added'
        else:
            assert job.network_mutation_intent is None
            assert step.state == 'ok'
            assert step.finished_at is not None
            assert 'addresses verified' in step.log
            assert address.state == 'added'
