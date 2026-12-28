import asyncio
from types import SimpleNamespace

import pytest

from wgoctopus_orch.provision import ExecResult, ProvisionError, SshExecutor
from wgoctopus_orch.provision_steps import _harden_sshd, mgmt_user


async def cancel_twice(task, started, release):
    waiter = asyncio.create_task(started.wait())
    try:
        done, _ = await asyncio.wait({task, waiter}, timeout=5, return_when=asyncio.FIRST_COMPLETED)
        if task in done:
            await task  # Surface an early failure instead of waiting forever.
            pytest.fail('task completed before cleanup started')
        assert waiter in done, 'cleanup did not start within 5 seconds'
        task.cancel()
        await asyncio.sleep(0)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        release.set()
        waiter.cancel()
        await asyncio.gather(waiter, return_exceptions=True)


@pytest.mark.parametrize('fail', [False, True])
def test_rollback_waits_for_repeated_cancellation(fail):
    async def run():
        started, release = asyncio.Event(), asyncio.Event()

        class Executor:
            async def run(self, cmd, **kwargs):
                if 'mktemp -d' in cmd:
                    return ExecResult(0, '/tmp/wgoctopus-sshd.ABC123', '')
                if 'cp -p /tmp/wgoctopus-sshd.ABC123/main' in cmd:
                    started.set()
                    await release.wait()
                    if fail:
                        raise RuntimeError('rollback exploded')
                    return ExecResult(0, '', '')
                if kwargs.get('stdin'):
                    raise RuntimeError('setup failed')
                return ExecResult(0, '', '')

        ctx = SimpleNamespace(executor=Executor(), node=SimpleNamespace(ssh_user='root'), settings=None)
        task = asyncio.create_task(_harden_sshd(ctx, 'manager', 'PermitRootLogin no\n'))
        await cancel_twice(task, started, release)
        if fail:
            with pytest.raises(ProvisionError, match='rollback failed.*rollback exploded'):
                await task
        else:
            with pytest.raises(asyncio.CancelledError):
                await task
    asyncio.run(run())


def test_handoff_commit_failure_close_waits_for_repeated_cancellation(monkeypatch):
    async def run():
        started, release = asyncio.Event(), asyncio.Event()
        closed = []

        class Management:
            async def close(self):
                started.set()
                await release.wait()
                closed.append(True)

        class Bootstrap:
            async def run(self, cmd, **kwargs):
                return ExecResult(0, '', '')

            async def open_verified_management(self, node, settings):
                return Management()

        async def install(*args):
            pass

        monkeypatch.setattr('wgoctopus_orch.provision_steps._install_user', install)
        def commit(*args):
            raise RuntimeError('commit failed')
        ctx = SimpleNamespace(options={}, extra={'pending_candidate': ('private', 'public')},
                              secrets=[], executor=Bootstrap(), node=SimpleNamespace(agent_port=123),
                              settings=None, commit_handoff=commit, crypto_encrypt=lambda key: key)
        task = asyncio.create_task(mgmt_user(ctx))
        await cancel_twice(task, started, release)
        with pytest.raises(asyncio.CancelledError):
            await task
        assert closed == [True]
    asyncio.run(run())


def test_verify_management_close_waits_for_repeated_cancellation():
    async def run():
        started, release = asyncio.Event(), asyncio.Event()
        closed = []
        class Management:
            async def close(self):
                started.set()
                await release.wait()
                closed.append(True)
        executor = SshExecutor(None)
        async def open_management(*args):
            return Management()
        executor.open_verified_management = open_management
        task = asyncio.create_task(executor.verify_management(None, None))
        await cancel_twice(task, started, release)
        with pytest.raises(asyncio.CancelledError):
            await task
        assert closed == [True]
    asyncio.run(run())
