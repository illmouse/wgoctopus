import asyncio

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Node, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ProvisionRunner, Step


@pytest.mark.parametrize("outcome", ["ok", "skipped", "failed", "cancelled"])
def test_step_logs_are_isolated(session, crypto, outcome):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name="step-logs", ssh_host="host", ssh_user="root", mgmt_mode="push",
                    agent_token_enc=crypto.encrypt("agent-token"))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    async def first(ctx):
        ctx.log("first agent-token")
        ctx.extra["shared"] = True

    async def second(ctx):
        assert ctx.extra["shared"]
        ctx.log("second agent-token")
        if outcome == "failed":
            raise ValueError("failure agent-token")
        if outcome == "cancelled":
            raise asyncio.CancelledError
        return outcome

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step("first", first), Step("second", second)])
    job_id = runner.create_job(node_id)
    if outcome == "cancelled":
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(runner.run_job(job_id))
    else:
        asyncio.run(runner.run_job(job_id))

    with factory() as s:
        steps = s.scalars(select(ProvisionStep).where(ProvisionStep.job_id == job_id)
                          .order_by(ProvisionStep.seq)).all()
        assert (steps[0].state, steps[0].log) == ("ok", "first ***")
        expected = {"ok": ("ok", "second ***"),
                    "skipped": ("skipped", "second ***"),
                    "failed": ("failed", "second ***\nfailure ***"),
                    "cancelled": ("failed", "second ***\ncancelled")}
        assert (steps[1].state, steps[1].log) == expected[outcome]
        assert s.get(ProvisionJob, job_id).state == {
            "ok": "succeeded", "skipped": "succeeded",
            "failed": "failed", "cancelled": "cancelled",
        }[outcome]


@pytest.mark.parametrize('status', [7, None])
def test_command_failure_logs_output_and_redacts_before_truncation(session, crypto, status):
    from types import SimpleNamespace

    from wgoctopus_orch.provision import SshExecutor

    class Process:
        async def wait(self):
            return SimpleNamespace(exit_status=status, stdout=b'x' * 1800 + b' agent-token tail',
                                   stderr=b'error agent-token')

    class Connection:
        async def create_process(self, command, **kwargs):
            if command.startswith('flock -x '):
                from conftest import LockProcess
                return LockProcess()
            return Process()

        def close(self):
            pass

        async def wait_closed(self):
            pass

    async def command(ctx):
        await ctx.executor.run('test')

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='command-logs', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('agent-token'))
        s.add(node)
        s.flush()
        node_id = node.id
    runner = ProvisionRunner(factory, crypto, crypto,
        executor_factory=lambda *_: SshExecutor(Connection()), steps=[Step('command', command)])
    job_id = runner.create_job(node_id)
    asyncio.run(runner.run_job(job_id))
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        step = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id))
        assert job.state == step.state == 'failed'
        assert 'agent-token' not in job.error and 'agent-token' not in step.log
        assert 'tail' in step.log and 'error ***' in step.log
        assert ('rc=7' if status else 'outcome unknown') in step.log
