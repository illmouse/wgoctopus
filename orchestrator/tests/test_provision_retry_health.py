import asyncio

from test_provision_cleanup_runner import setup  # noqa: F401

from wgoctopus_orch.models import ProvisionHandoff, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ExecResult, Step
from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient
from wgoctopus_orch.provision_steps import harden, mgmt_user, wait_healthy


def test_retry_rechecks_health_before_resuming_cleanup(setup, monkeypatch):  # noqa: F811
    factory, runner, ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('health check', wait_healthy),
                    Step('host security', harden)]
    original_run = ssh.run
    original_prepare = SshCleanupClient.prepare
    healthy = True
    checks = []

    async def command(cmd, **kwargs):
        if cmd.startswith('curl '):
            checks.append(healthy)
            return ExecResult(0 if healthy else 1, '', '')
        return await original_run(cmd, **kwargs)

    async def fail_prepare(client, plan):
        raise RuntimeError('cleanup interrupted')

    ssh.run = command
    monkeypatch.setattr(SshCleanupClient, 'prepare', fail_prepare)
    options = {'harden': True, 'bootstrap_auth_policy': 'keyonly',
               'health_attempts': 1, 'health_interval': 0}
    parent = runner.create_job(node_id, options)
    asyncio.run(runner.run_job(parent))
    with factory() as session:
        assert session.get(ProvisionJob, parent).state == 'failed'
        assert session.query(ProvisionStep).filter_by(job_id=parent, name='health check').one().state == 'ok'
        assert session.get(ProvisionHandoff, node_id).status == 'pending'
    assert ssh.applies == 0

    monkeypatch.setattr(SshCleanupClient, 'prepare', original_prepare)
    healthy = False
    retry = runner.create_job(node_id, options, retry_of_job_id=parent)
    asyncio.run(runner.run_job(retry))
    with factory() as session:
        job = session.get(ProvisionJob, retry)
        assert job.state == 'failed'
        assert 'agent did not become healthy' in job.error
        assert session.query(ProvisionStep).filter_by(job_id=retry, name='health check').one().state == 'failed'
        assert session.query(ProvisionStep).filter_by(job_id=retry, name='host security').one().state == 'pending'
        assert session.get(ProvisionHandoff, node_id).status == 'pending'
    assert ssh.applies == 0

    healthy = True
    retry_again = runner.create_job(node_id, options, retry_of_job_id=retry)
    asyncio.run(runner.run_job(retry_again))
    with factory() as session:
        job = session.get(ProvisionJob, retry_again)
        assert job.state == 'succeeded', job.error
        assert session.get(ProvisionHandoff, node_id).status == 'completed'
    assert checks == [True, False, True]
    assert ssh.applies == 1
