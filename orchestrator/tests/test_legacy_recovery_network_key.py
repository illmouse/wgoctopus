from types import SimpleNamespace

import pytest

from wgoctopus_orch.provision import ExecResult, ProvisionError
from wgoctopus_orch.provision_legacy_recovery import reconcile


@pytest.mark.asyncio
async def test_hop_verification_requires_matching_interface(monkeypatch):
    from wgoctopus_orch import provision_addresses

    async def scan(_):
        return [{'address': '192.0.2.1', 'iface': 'eth0', 'family': 'inet', 'scope': 'global'}]

    monkeypatch.setattr(provision_addresses, 'scan', scan)
    node = SimpleNamespace(kind='hop', ssh_host='192.0.2.1', wan_interface='eth0', hop_ip='192.0.2.1')
    ctx = SimpleNamespace(executor=object(), node=node, log=lambda _: None)
    assert await reconcile(ctx, 'hop network') == 'skipped'
    node.wan_interface = 'eth1'
    with pytest.raises(ProvisionError, match='hop networking'):
        await reconcile(ctx, 'hop network')


@pytest.mark.asyncio
async def test_pull_key_requires_matching_private_public_and_stored():
    class Executor:
        async def run(self, command, **kwargs):
            if 'ssh-keygen -y' in command:
                return ExecResult(0, 'ssh-ed25519 AAAA comment\n', '')
            if command.startswith('cat '):
                return ExecResult(0, 'ssh-ed25519 AAAA other\n', '')
            raise AssertionError(command)

    node = SimpleNamespace(mgmt_mode='pull', pull_public_key='ssh-ed25519 AAAA')
    ctx = SimpleNamespace(executor=Executor(), node=node, extra={}, log=lambda _: None)
    assert await reconcile(ctx, 'node key', 'ok') == 'skipped'
    assert ctx.extra['pull_public_key'] == node.pull_public_key
    node.pull_public_key = 'ssh-ed25519 BBBB'
    with pytest.raises(ProvisionError, match='stored node public key'):
        await reconcile(ctx, 'node key', 'ok')


@pytest.mark.asyncio
async def test_unowned_existing_key_is_not_replaced():
    class Executor:
        async def run(self, command, **kwargs):
            assert command.startswith('test ! -e')
            return ExecResult(1, '', '')

    node = SimpleNamespace(mgmt_mode='pull', pull_public_key=None)
    ctx = SimpleNamespace(executor=Executor(), node=node, extra={}, log=lambda _: None)
    with pytest.raises(ProvisionError, match='node key ownership'):
        await reconcile(ctx, 'node key', 'failed')


@pytest.mark.asyncio
async def test_interrupted_token_requires_evidence_and_never_creates():
    class Executor:
        def __init__(self):
            self.commands = []
            self.present = False

        async def run(self, command, **kwargs):
            self.commands.append(command)
            assert command.startswith('cat ')
            return ExecResult(0, 'token\n', '') if self.present else ExecResult(1, '', '')

    executor = Executor()
    ctx = SimpleNamespace(executor=executor, token='token', log=lambda _: None)
    with pytest.raises(ProvisionError, match='cannot verify agent token'):
        await reconcile(ctx, 'agent token', 'running')
    executor.present = True
    assert await reconcile(ctx, 'agent token', 'running') == 'skipped'
    assert len(executor.commands) == 2


@pytest.mark.asyncio
async def test_interrupted_addresses_are_not_reconstructed():
    ctx = SimpleNamespace(executor=object())
    with pytest.raises(ProvisionError, match='interrupted address inputs'):
        await reconcile(ctx, 'addresses', 'running')


@pytest.mark.asyncio
@pytest.mark.parametrize('state', ['failed', 'running'])
async def test_uncertain_token_never_recreated(state):
    class Executor:
        async def run(self, command, **kwargs):
            assert command == 'cat /etc/wgoctopus/token'
            return ExecResult(1, '', '')

    ctx = SimpleNamespace(executor=Executor(), token='token', log=lambda _: None)
    with pytest.raises(ProvisionError, match='cannot verify agent token'):
        await reconcile(ctx, 'agent token', state)


@pytest.mark.asyncio
async def test_missing_docker_does_not_install_over_late_repository_conflict():
    class Executor:
        async def run(self, command, **kwargs):
            assert command.startswith('docker version')
            return ExecResult(1, '', '')

    ctx = SimpleNamespace(executor=Executor(), extra={'distro': 'debian'})
    with pytest.raises(ProvisionError, match='cannot verify Docker'):
        await reconcile(ctx, 'docker', 'skipped')


@pytest.mark.asyncio
async def test_cancelled_inspection_finishing_late_cannot_write_host():
    import asyncio

    started = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()
    commands = []
    detached = []

    class Executor:
        async def run(self, command, **kwargs):
            commands.append(command)
            assert command == 'cat /etc/wgoctopus/token'

            async def remote():
                started.set()
                await release.wait()
                finished.set()
                return ExecResult(0, 'token\n', '')

            task = asyncio.create_task(remote())
            detached.append(task)
            return await asyncio.shield(task)

    ctx = SimpleNamespace(executor=Executor(), token='token', log=lambda _: None)
    recovery = asyncio.create_task(reconcile(ctx, 'agent token', 'skipped'))
    await started.wait()
    recovery.cancel()
    with pytest.raises(asyncio.CancelledError):
        await recovery
    release.set()
    await finished.wait()
    await detached[0]
    assert commands == ['cat /etc/wgoctopus/token']
