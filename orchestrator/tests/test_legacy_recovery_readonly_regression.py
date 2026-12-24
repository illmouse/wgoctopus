"""Legacy recovery must not create missing host resources during inspection."""

import asyncio
import sys
from types import SimpleNamespace

import pytest

from wgoctopus_orch.provision import ExecResult, ProvisionError
from wgoctopus_orch.provision_legacy_recovery import reconcile


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('step', 'expected_command', 'error'),
    [
        ('packages', 'for p in ', 'base packages'),
        ('agent token', 'cat /etc/wgoctopus/token', 'agent token'),
        ('agent image', 'docker image inspect ', 'agent image'),
        ('agent container', 'docker inspect ', 'running agent container'),
        ('fail2ban', 'cat /etc/fail2ban/jail.d/wgoctopus.conf', 'fail2ban configuration'),
    ],
)
@pytest.mark.parametrize('historical_state', [None, 'skipped', 'failed'])
async def test_missing_legacy_resources_fail_closed_without_writes(
    step, expected_command, error, historical_state
):
    class Executor:
        def __init__(self):
            self.commands = []

        async def run(self, command, **kwargs):
            self.commands.append(command)
            assert command.startswith(expected_command)
            assert kwargs.get('check') is False
            return ExecResult(1, '', '')

    executor = Executor()
    ctx = SimpleNamespace(
        executor=executor,
        node=SimpleNamespace(agent_port=18080, kind='exit', mgmt_mode='push', name='n'),
        options={'harden': True},
        settings=SimpleNamespace(agent_image='image', fail2ban_ignoreip=()),
        token='token',
        extra={'distro': 'debian', 'image_id': 'sha256:' + 'a' * 64},
        log=lambda _: None,
    )
    with pytest.raises(ProvisionError, match=error):
        await reconcile(ctx, step, historical_state)
    assert len(executor.commands) == 1


@pytest.mark.asyncio
async def test_delayed_old_command_does_not_authorize_token_repair(tmp_path):
    token = tmp_path / 'token'
    bootstrap_key = tmp_path / 'bootstrap-key'
    bootstrap_key.write_text('retained')
    process = await asyncio.create_subprocess_exec(
        sys.executable, '-c',
        'import pathlib, sys; sys.stdin.readline(); pathlib.Path(sys.argv[1]).write_text("old")',
        str(token), stdin=asyncio.subprocess.PIPE,
    )

    class Executor:
        def __init__(self):
            self.commands = []

        async def run(self, command, **kwargs):
            self.commands.append(command)
            assert command == 'cat /etc/wgoctopus/token'
            assert kwargs.get('check') is False
            if token.exists():
                return ExecResult(0, token.read_text() + '\n', '')
            return ExecResult(1, '', '')

    executor = Executor()
    ctx = SimpleNamespace(executor=executor, token='new')
    try:
        with pytest.raises(ProvisionError, match='cannot verify agent token'):
            await reconcile(ctx, 'agent token', 'failed')
        assert not token.exists()
        assert bootstrap_key.read_text() == 'retained'
        assert executor.commands == ['cat /etc/wgoctopus/token']
    finally:
        process.stdin.write(b'continue\n')
        await process.stdin.drain()
        process.stdin.close()
        await asyncio.wait_for(process.wait(), timeout=5)

    assert process.returncode == 0
    assert token.read_text() == 'old'
    with pytest.raises(ProvisionError, match='conflicting agent token'):
        await reconcile(ctx, 'agent token', 'failed')
    assert token.read_text() == 'old'
    assert bootstrap_key.read_text() == 'retained'
