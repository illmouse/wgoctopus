import asyncio
import subprocess
from types import SimpleNamespace

import pytest

from wgoctopus_orch.provision import ExecResult, ProvisionError
from wgoctopus_orch.provision_steps import _harden_sshd, harden

EFFECTIVE = '''permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
pubkeyauthentication yes
allowtcpforwarding local
x11forwarding no
maxauthtries 3
logingracetime 30
allowusers wgoctopus
'''


class LocalExecutor:
    def __init__(self, root, fail=None):
        self.root = root
        self.fail = fail
        self.reloads = 0
        self.verified = 0

    async def run(self, cmd, *, stdin=None, check=True, **kwargs):
        if 'mktemp -d /tmp/wgoctopus-sshd.' in cmd:
            (self.root / 'backup').mkdir(exist_ok=True)
            return ExecResult(0, '/tmp/wgoctopus-sshd.ABC123\n', '')
        if cmd == 'sshd -t':
            return ExecResult(int(self.fail == 'syntax'), '', '')
        if cmd.startswith('sshd -T'):
            return ExecResult(0, EFFECTIVE.replace('passwordauthentication no', 'passwordauthentication yes') if self.fail == 'effective' else EFFECTIVE, '')
        if cmd.startswith("printf '%s'"):
            return ExecResult(0, '192.0.2.1 1234 192.0.2.2 22', '')
        if cmd.startswith('systemctl reload'):
            self.reloads += 1
            if self.fail == 'reload':
                raise ProvisionError('reload failed')
            return ExecResult(0, '', '')
        cmd = cmd.replace('/tmp/wgoctopus-sshd.ABC123', str(self.root / 'backup'))
        cmd = cmd.replace('/etc/ssh', str(self.root / 'ssh'))
        cmd = cmd.replace('systemctl reload ssh 2>/dev/null || systemctl reload sshd', 'true')
        result = await asyncio.to_thread(
            subprocess.run, cmd, shell=True, input=stdin, capture_output=True, check=False
        )
        if check and result.returncode:
            raise ProvisionError(result.stderr.decode())
        return ExecResult(result.returncode, result.stdout.decode(), result.stderr.decode())

    async def verify_management(self, node, settings):
        self.verified += 1
        assert node.ssh_user == 'wgoctopus'
        if self.fail == 'verify':
            raise ProvisionError('verification failed')


def context(tmp_path, fail=None):
    ssh = tmp_path / 'ssh'
    (ssh / 'sshd_config.d').mkdir(parents=True)
    (ssh / 'sshd_config').write_text('PasswordAuthentication yes\nInclude /etc/ssh/sshd_config.d/*.conf\nMatch User other\n    X11Forwarding yes\n')
    (ssh / 'sshd_config.d/01-cloud.conf').write_text('PermitRootLogin yes\n')
    (ssh / 'sshd_config.d/99-wgoctopus-hardening.conf').write_text('old policy\n')
    ex = LocalExecutor(tmp_path, fail)
    return SimpleNamespace(executor=ex, node=SimpleNamespace(ssh_user='root'), settings=None), ssh


def test_migration_and_idempotency(tmp_path):
    ctx, ssh = context(tmp_path)
    for _ in range(2):
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    main = (ssh / 'sshd_config').read_text()
    include = f'Include {ssh}/wgoctopus-hardening.conf'
    assert main.count(include) == 1
    assert main.startswith(include + '\nPasswordAuthentication yes')
    assert 'Match User other' in main
    assert (ssh / 'sshd_config.d/01-cloud.conf').read_text() == 'PermitRootLogin yes\n'
    assert not (ssh / 'sshd_config.d/99-wgoctopus-hardening.conf').exists()
    assert ctx.executor.verified == 2
    assert ctx.node.ssh_user == 'root'


@pytest.mark.parametrize('failure', ['syntax', 'effective', 'reload', 'verify'])
def test_rollback(tmp_path, failure):
    ctx, ssh = context(tmp_path, failure)
    before = (ssh / 'sshd_config').read_text()
    (ssh / 'wgoctopus-hardening.conf').write_text('previous policy\n')
    with pytest.raises(ProvisionError):
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert (ssh / 'sshd_config').read_text() == before
    assert (ssh / 'wgoctopus-hardening.conf').read_text() == 'previous policy\n'
    assert (ssh / 'sshd_config.d/99-wgoctopus-hardening.conf').read_text() == 'old policy\n'
    assert ctx.node.ssh_user == 'root'


def test_disabled_hardening():
    ctx = SimpleNamespace(options={'harden': False}, log=lambda message: None)
    assert asyncio.run(harden(ctx)) == 'skipped'


def test_root_management_user_rejected(tmp_path):
    ctx, ssh = context(tmp_path)
    before = (ssh / 'sshd_config').read_text()
    with pytest.raises(ProvisionError, match='invalid mgmt_user'):
        asyncio.run(_harden_sshd(ctx, 'root', 'PermitRootLogin no\n'))
    assert (ssh / 'sshd_config').read_text() == before


def test_connection_context_bypasses_sudo(tmp_path):
    ctx, _ = context(tmp_path)

    class Connection:
        async def run(self, cmd, **kwargs):
            assert 'SSH_CONNECTION' in cmd
            return SimpleNamespace(stdout='198.51.100.1 5555 192.0.2.2 22')

    ctx.executor.conn = Connection()
    asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert ctx.executor.verified == 1
