from pathlib import Path
from types import SimpleNamespace

import pytest

from wgoctopus_orch import provision_systemd
from wgoctopus_orch.provision import ExecResult, ProvisionError
from wgoctopus_orch.provision_steps import docker, image, run_agent


class Executor:
    def __init__(self, *, conflict=False, installed=True):
        self.calls = []
        self.conflict = conflict
        self.installed = installed

    async def run(self, cmd, **kwargs):
        self.calls.append((cmd, kwargs))
        if 'docker inspect' in cmd:
            return ExecResult(0 if self.conflict else 1, '', '')
        if 'LoadState' in cmd:
            return ExecResult(0, 'loaded' if self.installed else 'not-found', '')
        return ExecResult(0, '', '')


def context(executor, distro='debian'):
    return SimpleNamespace(executor=executor, extra={'distro': distro, 'arch': 'x86_64'},
                           options={'method': 'systemd'},
                           node=SimpleNamespace(agent_port=18080, kind='awg', mgmt_mode='push', name='node'),
                           log=lambda _: None)


@pytest.mark.asyncio
async def test_systemd_install_stages_before_stopping_and_skips_docker(monkeypatch):
    monkeypatch.setattr(Path, 'is_file', lambda _: True)
    ex = Executor()
    ctx = context(ex)
    assert await docker(ctx) == 'skipped'
    assert await image(ctx) == 'skipped'
    await run_agent(ctx)
    commands = [cmd for cmd, _ in ex.calls]
    transfers = [i for i, (_, args) in enumerate(ex.calls) if args.get('stdin_path')]
    stop = next(i for i, cmd in enumerate(commands) if cmd == 'systemctl stop wgoctopus-agent.service')
    replace = next(i for i, cmd in enumerate(commands) if cmd.startswith('mv -f /usr/local/bin/'))
    assert len(transfers) == 2 and max(transfers) < stop < replace
    unit = next(args['stdin'].decode() for _, args in ex.calls if 'stdin' in args)
    assert '/etc/wgoctopus/token' in unit and '--state-dir' in unit
    assert 'systemctl daemon-reload && systemctl enable --now wgoctopus-agent.service' in commands


@pytest.mark.asyncio
@pytest.mark.parametrize('distro,conflict', [('alpine', False), ('debian', True)])
async def test_systemd_refuses_unsupported_or_running_container(distro, conflict):
    ex = Executor(conflict=conflict)
    with pytest.raises(ProvisionError):
        await provision_systemd.run_systemd_agent(context(ex, distro))
    assert not any(args.get('stdin_path') for _, args in ex.calls)


@pytest.mark.asyncio
async def test_systemd_does_not_stop_existing_service_when_artifact_missing(monkeypatch):
    monkeypatch.setattr(Path, 'is_file', lambda _: False)
    ex = Executor()
    with pytest.raises(ProvisionError, match='binaries'):
        await provision_systemd.run_systemd_agent(context(ex))
    assert not any('systemctl stop' in cmd for cmd, _ in ex.calls)


def test_empty_timeout_is_reported_by_checked_job(session, crypto):
    import asyncio

    from sqlalchemy import select
    from sqlalchemy.orm import sessionmaker

    from wgoctopus_orch.models import Node, ProvisionJob, ProvisionStep
    from wgoctopus_orch.provision import ProvisionRunner, Step

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='timeout', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    async def timeout_step(ctx):
        raise TimeoutError()

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step('timeout', timeout_step)])
    job_id = runner.create_job(node_id)
    with pytest.raises(ProvisionError, match='provisioning step failed .TimeoutError.'):
        asyncio.run(runner.run_job_checked(job_id))
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id))
        assert job.state == 'failed'
        assert job.error == row.log == 'provisioning step failed (TimeoutError)'
