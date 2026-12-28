import asyncio
from types import SimpleNamespace

import pytest

from wgoctopus_orch.provision import ExecResult, ProvisionError
from wgoctopus_orch.provision_steps import STEPS, fail2ban, harden


class FakeSSH:
    def __init__(self, fail=None, runtime=None):
        self.commands = []
        self.fail = fail
        self.runtime = runtime or ExecResult(0, '', '')

    async def run(self, command, **kwargs):
        self.commands.append((command, kwargs))
        if self.fail and self.fail in command:
            raise ProvisionError('injected install failure')
        return self.runtime if 'status sshd' in command else ExecResult(0, '', '')


def context(executor, hardening=True):
    return SimpleNamespace(options={'harden': hardening}, executor=executor,
                           extra={'distro': 'debian'},
                           settings=SimpleNamespace(fail2ban_ignoreip=('192.0.2.1',)),
                           log=lambda message: None)


def test_order_repeat_and_jail_content():
    ssh = FakeSSH()
    ctx = context(ssh)
    asyncio.run(fail2ban(ctx))
    first = list(ssh.commands)
    asyncio.run(fail2ban(ctx))
    assert ssh.commands == first * 2
    commands = [command for command, _ in first]
    assert 'apt-get update' in commands[0]
    assert 'python3-systemd' in commands[1]
    assert 'install -y fail2ban' in commands[2]
    assert commands[4].startswith('tee /etc/fail2ban/jail.d/wgoctopus.conf')
    assert b'backend = systemd' in first[4][1]['stdin']
    assert b'192.0.2.1' in first[4][1]['stdin']
    assert commands[5:7] == ['fail2ban-client -t', 'systemctl enable --now fail2ban']
    assert 'fail2ban-client ping' in commands[7]
    assert commands[8] == 'systemctl reload fail2ban'
    assert 'fail2ban-client status sshd' in commands[9]


@pytest.mark.parametrize('package', ['apt-get update', 'python3-systemd', 'install -y fail2ban'])
def test_failed_install_stops(package):
    ssh = FakeSSH(fail=package)
    with pytest.raises(ProvisionError, match='install failure'):
        asyncio.run(fail2ban(context(ssh)))
    assert all('jail.d' not in cmd and 'systemctl' not in cmd for cmd, _ in ssh.commands)
    if package == 'apt-get update':
        assert len(ssh.commands) == 1


def test_reload_failure_does_not_accept_old_jail():
    ssh = FakeSSH(fail='systemctl reload fail2ban')
    with pytest.raises(ProvisionError, match='install failure'):
        asyncio.run(fail2ban(context(ssh)))
    assert not any('status sshd' in command for command, _ in ssh.commands)


def test_missing_jail_fails():
    ssh = FakeSSH(runtime=ExecResult(1, '', 'jail missing'))
    with pytest.raises(ProvisionError, match='jail missing'):
        asyncio.run(fail2ban(context(ssh)))


@pytest.mark.parametrize('value', [False, None, 1])
def test_opt_in_required(value):
    ssh = FakeSSH()
    assert asyncio.run(fail2ban(context(ssh, value))) == 'skipped'
    assert not ssh.commands


@pytest.mark.parametrize('distro', ['fedora', None])
def test_unsupported_distribution_fails_closed(distro):
    ssh = FakeSSH()
    ctx = context(ssh)
    ctx.extra['distro'] = distro
    with pytest.raises(ProvisionError, match='unsupported distribution'):
        asyncio.run(fail2ban(ctx))
    assert not ssh.commands


def test_registered_after_cleanup():
    funcs = [step.fn for step in STEPS]
    assert funcs.index(fail2ban) == funcs.index(harden) + 1


@pytest.mark.parametrize('ready_after,expected', [(99, 1), (3, 0)])
def test_readiness_loop(tmp_path, ready_after, expected):
    import os
    import subprocess

    ssh = FakeSSH()
    asyncio.run(fail2ban(context(ssh)))
    scripts = {
        'systemctl': 'exit 0',
        'sleep': 'exit 0',
        'fail2ban-client': (f'n=$(cat "{tmp_path}/count" 2>/dev/null || echo 0); '
                            f'n=$((n+1)); echo "$n" > "{tmp_path}/count"; '
                            f'[ "$n" -ge {ready_after} ]'),
    }
    for name, script in scripts.items():
        path = tmp_path / name
        path.write_text('#!/bin/sh\n' + script + '\n')
        path.chmod(0o755)
    result = subprocess.run(ssh.commands[-1][0], check=False, shell=True,
                            env={**os.environ, 'PATH': str(tmp_path) + ':/usr/bin:/bin'},
                            capture_output=True, timeout=5)
    assert result.returncode == expected
    assert int((tmp_path / 'count').read_text()) == min(ready_after, 5)


@pytest.mark.parametrize('ready_after,expected', [(3, 0), (99, 1)])
def test_startup_ping_loop(tmp_path, ready_after, expected):
    import os
    import subprocess

    ssh = FakeSSH()
    asyncio.run(fail2ban(context(ssh)))
    for name, script in {
        'sleep': 'exit 0',
        'fail2ban-client': (f'n=$(cat "{tmp_path}/count" 2>/dev/null || echo 0); '
                            f'n=$((n+1)); echo "$n" > "{tmp_path}/count"; '
                            f'[ "$n" -ge {ready_after} ]'),
    }.items():
        path = tmp_path / name
        path.write_text('#!/bin/sh\n' + script + '\n')
        path.chmod(0o755)
    command = next(command for command, _ in ssh.commands if 'fail2ban-client ping' in command)
    result = subprocess.run(command, check=False, shell=True,
                            env={**os.environ, 'PATH': str(tmp_path) + ':/usr/bin:/bin'},
                            capture_output=True, timeout=5)
    assert result.returncode == expected
    assert int((tmp_path / 'count').read_text()) == min(ready_after, 5)
    if expected:
        assert b'did not become ready for reload' in result.stderr


def test_startup_exhaustion_stops_before_reload_or_old_jail_check():
    class UnreadySSH(FakeSSH):
        async def run(self, command, **kwargs):
            if 'fail2ban-client ping' in command:
                self.commands.append((command, kwargs))
                return ExecResult(1, '', 'server not ready')
            return await super().run(command, **kwargs)

    ssh = UnreadySSH()
    with pytest.raises(ProvisionError, match='startup failed: server not ready'):
        asyncio.run(fail2ban(context(ssh)))
    assert not any('systemctl reload' in command or 'status sshd' in command
                   for command, _ in ssh.commands)
