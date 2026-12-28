import asyncio
from types import SimpleNamespace

import pytest

from wgoctopus_orch.provision import ExecResult, ProvisionError
from wgoctopus_orch.provision_steps import mgmt_user


class Executor:
    def __init__(self, *, present=False, ready=True, fail_install=False, use_sudo=False):
        self.present = present
        self.ready = ready
        self.fail_install = fail_install
        self.use_sudo = use_sudo
        self.commands = []

    async def run(self, cmd, **kwargs):
        self.commands.append(cmd)
        if cmd == 'command -v sudo >/dev/null':
            return ExecResult(not self.present, '', '')
        if 'apt-get install' in cmd:
            if self.fail_install:
                raise ProvisionError('apt failed (rc=1)')
            self.present = True
        if cmd.startswith('command -v sudo >/dev/null &&'):
            return ExecResult(not (self.present and self.ready), '', '')
        return ExecResult(0, '', '')


def context(executor, distro='debian'):
    return SimpleNamespace(executor=executor, extra={'distro': distro, 'pending_candidate': ('private', 'public')},
                           options={}, secrets=[], node=SimpleNamespace(agent_port=1234),
                           log=lambda message: None)


@pytest.mark.parametrize('distro', ['debian', 'ubuntu'])
def test_missing_sudo_installed_before_account(monkeypatch, distro):
    executor = Executor()
    seen = []

    async def install(ctx, name, key):
        seen.extend(executor.commands)
        raise RuntimeError('stop after prerequisite')

    monkeypatch.setattr('wgoctopus_orch.provision_steps._install_user', install)
    with pytest.raises(RuntimeError, match='stop after prerequisite'):
        asyncio.run(mgmt_user(context(executor, distro)))
    assert any('apt-get install -y -qq sudo' in cmd for cmd in seen)
    assert any('test -d /etc/sudoers.d' in cmd for cmd in seen)


def test_existing_sudo_is_not_reinstalled(monkeypatch):
    executor = Executor(present=True)

    async def install(*args):
        raise RuntimeError('reached account install')

    monkeypatch.setattr('wgoctopus_orch.provision_steps._install_user', install)
    with pytest.raises(RuntimeError, match='reached account install'):
        asyncio.run(mgmt_user(context(executor)))
    assert not any('apt-get' in cmd for cmd in executor.commands)


@pytest.mark.parametrize(('executor', 'distro', 'message'), [
    (Executor(fail_install=True), 'debian', 'sudo installation failed'),
    (Executor(present=True, ready=False), 'debian', 'visudo and /etc/sudoers.d'),
    (Executor(ready=False), 'ubuntu', 'visudo and /etc/sudoers.d'),
    (Executor(), 'other', 'install sudo before provisioning'),
    (Executor(use_sudo=True), 'debian', 'install sudo before provisioning'),
])
def test_failure_precedes_account_install(monkeypatch, executor, distro, message):
    async def install(*args):
        pytest.fail('account installation must not run')

    monkeypatch.setattr('wgoctopus_orch.provision_steps._install_user', install)
    with pytest.raises(ProvisionError, match=message):
        asyncio.run(mgmt_user(context(executor, distro)))
