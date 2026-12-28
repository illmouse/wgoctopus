import asyncio
import os
import shlex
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
            return ExecResult(0, EFFECTIVE.replace('permitrootlogin no', 'permitrootlogin yes') if self.fail == 'effective' else EFFECTIVE, '')
        if cmd.startswith("printf '%s'"):
            return ExecResult(0, '192.0.2.1 1234 192.0.2.2 22', '')
        if cmd.startswith('systemctl reload'):
            self.reloads += 1
            if self.fail == 'reload':
                raise ProvisionError('reload failed')
            return ExecResult(0, '', '')
        cmd = cmd.replace('/tmp/wgoctopus-sshd.ABC123', str(self.root / 'backup'))
        # Emulate root ownership only in the local test sandbox.
        cmd = cmd.replace('st.st_uid != 0', f'st.st_uid != {os.getuid()}')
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
    assert (ssh / 'sshd_config.d/99-wgoctopus-hardening.conf').read_text() == 'old policy\n'
    assert ctx.executor.verified == 2
    assert ctx.node.ssh_user == 'root'


def test_hardening_shell_contains_real_quotes(tmp_path):
    ctx, ssh = context(tmp_path)
    run = ctx.executor.run
    scripts = []

    async def capture(cmd, **kwargs):
        if kwargs.get('stdin') is not None:
            scripts.append(shlex.split(cmd)[-1])
        return await run(cmd, **kwargs)

    ctx.executor.run = capture
    asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert len(scripts) == 1
    assert chr(92) + chr(34) not in scripts[0]
    assert (ssh / 'wgoctopus-hardening.conf').read_text() == 'PermitRootLogin no\n'
    assert not list(ssh.glob('.wgoctopus-config.*'))


@pytest.mark.parametrize('failure', ['syntax', 'effective', 'reload', 'verify'])
def test_rollback(tmp_path, failure):
    ctx, ssh = context(tmp_path, failure)
    before = (ssh / 'sshd_config').read_text()
    (ssh / 'wgoctopus-hardening.conf').write_text('PermitRootLogin no\n')
    with pytest.raises(ProvisionError):
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert (ssh / 'sshd_config').read_text() == before
    assert (ssh / 'wgoctopus-hardening.conf').read_text() == 'PermitRootLogin no\n'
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


@pytest.mark.parametrize('failure', ['connection', 'sudo', 'missing'])
def test_preflight_failure_never_changes_sshd(tmp_path, failure):
    ctx, ssh = context(tmp_path)
    ctx.node.ssh_user = 'wgoctopus'
    ctx.options = {'harden': True}
    ctx.extra = {'management_handoff_confirmed': True}
    ctx.log = lambda message: None
    before = {p.relative_to(ssh): p.read_bytes() for p in ssh.rglob('*') if p.is_file()}

    async def fail(node, settings):
        raise ProvisionError(failure)

    ctx.executor.verify_management = None if failure == 'missing' else fail
    with pytest.raises(ProvisionError):
        asyncio.run(harden(ctx))
    assert {p.relative_to(ssh): p.read_bytes() for p in ssh.rglob('*') if p.is_file()} == before
    assert ctx.executor.reloads == 0
    assert not (tmp_path / 'backup').exists()


def test_preflight_checks_before_modifying_sshd(tmp_path):
    ctx, ssh = context(tmp_path)
    ctx.node.ssh_user = 'wgoctopus'
    ctx.options = {'harden': True}
    ctx.extra = {'management_handoff_confirmed': True}
    ctx.log = lambda message: None
    verify = ctx.executor.verify_management

    async def check(node, settings):
        if ctx.executor.verified == 0:
            assert not (ssh / 'wgoctopus-hardening.conf').exists()
        await verify(node, settings)

    ctx.executor.verify_management = check
    asyncio.run(harden(ctx))
    assert ctx.executor.verified == 2
    assert (ssh / 'wgoctopus-hardening.conf').read_text() == 'PermitRootLogin no\n'


def test_conflicting_policy_is_preserved(tmp_path):
    ctx, ssh = context(tmp_path)
    policy = ssh / 'wgoctopus-hardening.conf'
    policy.write_text('AllowUsers someone-else\n')
    before = (ssh / 'sshd_config').read_text()
    with pytest.raises(ProvisionError, match='conflicts'):
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert policy.read_text() == 'AllowUsers someone-else\n'
    assert (ssh / 'sshd_config').read_text() == before


def test_reload_transient_connection_refusal_retries(tmp_path, monkeypatch):
    ctx, _ = context(tmp_path)
    verify = ctx.executor.verify_management
    calls = 0

    async def transient(node, settings):
        nonlocal calls
        calls += 1
        if calls < 3:
            raise ConnectionRefusedError()
        await verify(node, settings)

    async def no_wait(_):
        pass

    ctx.executor.verify_management = transient
    monkeypatch.setattr(asyncio, 'sleep', no_wait)
    asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert calls == 3
    assert ctx.executor.verified == 1


@pytest.mark.parametrize('bad_mode', [0o664, 0o646])
def test_untrusted_existing_policy_rejected(tmp_path, bad_mode):
    ctx, ssh = context(tmp_path)
    policy = ssh / 'wgoctopus-hardening.conf'
    policy.write_text('PermitRootLogin no\n')
    policy.chmod(bad_mode)
    before = (ssh / 'sshd_config').read_bytes()
    with pytest.raises(ProvisionError, match='untrusted'):
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert (ssh / 'sshd_config').read_bytes() == before
    assert ctx.executor.reloads == 0
    assert not (tmp_path / 'backup').exists()


def test_nonroot_owner_rejected_by_production_validator(tmp_path):
    ctx, ssh = context(tmp_path)
    policy = ssh / 'wgoctopus-hardening.conf'
    policy.write_text('PermitRootLogin no\n')
    run = ctx.executor.run

    async def production_owner(cmd, **kwargs):
        return await run(cmd.replace('st.st_uid != 0', 'st.st_uid != 4294967294'), **kwargs)

    ctx.executor.run = production_owner
    before = (ssh / 'sshd_config').read_bytes()
    with pytest.raises(ProvisionError, match='untrusted'):
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert (ssh / 'sshd_config').read_bytes() == before
    assert ctx.executor.reloads == 0


@pytest.mark.parametrize('kind', ['mode', 'owner', 'acl', 'safe'])
def test_policy_appearing_after_preflight(tmp_path, kind):
    import struct

    ctx, ssh = context(tmp_path)
    policy = ssh / 'wgoctopus-hardening.conf'
    before = (ssh / 'sshd_config').read_bytes()
    run = ctx.executor.run

    async def race(cmd, **kwargs):
        if kwargs.get('stdin') is not None:
            policy.write_text('PermitRootLogin no\n')
            if kind == 'mode':
                policy.chmod(0o666)
            elif kind == 'owner':
                cmd = cmd.replace('st.st_uid != 0', 'st.st_uid != 4294967294')
            elif kind == 'acl':
                acl = struct.pack('<I', 2) + b''.join(
                    struct.pack('<HHI', tag, perm, ident) for tag, perm, ident in [
                        (1, 6, 0xffffffff), (2, 4, os.getuid()),
                        (4, 4, 0xffffffff), (16, 4, 0xffffffff),
                        (32, 4, 0xffffffff),
                    ]
                )
                os.setxattr(policy, 'system.posix_acl_access', acl)
        return await run(cmd, **kwargs)

    ctx.executor.run = race
    if kind == 'safe':
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
        assert (ssh / 'sshd_config').read_bytes() != before
    else:
        with pytest.raises(ProvisionError):
            asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
        assert (ssh / 'sshd_config').read_bytes() == before
        assert ctx.executor.reloads == 0
    assert policy.read_text() == 'PermitRootLogin no\n'


def test_existing_policy_with_acl_is_rejected(tmp_path):
    import struct

    ctx, ssh = context(tmp_path)
    policy = ssh / 'wgoctopus-hardening.conf'
    policy.write_text('PermitRootLogin no\n')
    acl = struct.pack('<I', 2) + b''.join(
        struct.pack('<HHI', tag, perm, ident) for tag, perm, ident in [
            (1, 6, 0xffffffff), (2, 4, os.getuid()), (4, 4, 0xffffffff),
            (16, 4, 0xffffffff), (32, 4, 0xffffffff),
        ]
    )
    os.setxattr(policy, 'system.posix_acl_access', acl)
    before = (ssh / 'sshd_config').read_bytes()
    with pytest.raises(ProvisionError, match='untrusted'):
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert (ssh / 'sshd_config').read_bytes() == before
    assert ctx.executor.reloads == 0
    assert not (tmp_path / 'backup').exists()


@pytest.mark.parametrize('include', [
    'Include /etc/ssh/wgoctopus-hardening.conf',
    'Include /etc/ssh/wgoctopus-*.conf',
])
@pytest.mark.parametrize('failure', ['syntax', 'verify'])
def test_new_included_policy_rollback_and_retry(tmp_path, include, failure):
    ctx, ssh = context(tmp_path, failure)
    main = ssh / 'sshd_config'
    main.write_text(include + '\nPasswordAuthentication yes\n')
    before = main.read_bytes()
    policy = ssh / 'wgoctopus-hardening.conf'
    with pytest.raises(ProvisionError):
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert main.read_bytes() == before
    assert not policy.exists()
    assert not list(ssh.glob('.wgoctopus-policy.*'))
    if failure == 'verify':
        assert ctx.executor.reloads == 1
    ctx.executor.fail = None
    asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert policy.read_text() == 'PermitRootLogin no\n'


def test_rollback_preserves_replaced_policy(tmp_path):
    ctx, ssh = context(tmp_path, 'verify')
    policy = ssh / 'wgoctopus-hardening.conf'

    async def replace_policy(node, settings):
        policy.unlink()
        policy.write_text('replacement policy\n')
        raise ProvisionError('verification failed')

    ctx.executor.verify_management = replace_policy
    with pytest.raises(ProvisionError, match='verification failed'):
        asyncio.run(_harden_sshd(ctx, 'wgoctopus', 'PermitRootLogin no\n'))
    assert policy.read_text() == 'replacement policy\n'
