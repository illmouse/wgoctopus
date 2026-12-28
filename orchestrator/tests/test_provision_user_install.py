import asyncio
from types import SimpleNamespace

import pytest

from wgoctopus_orch.provision import ExecResult
from wgoctopus_orch.provision_steps import _install_user


class FakeExecutor:
    def __init__(self, lookup):
        self.lookup = lookup
        self.commands = []

    async def run(self, cmd, **kwargs):
        self.commands.append((cmd, kwargs))
        if cmd.startswith('getent passwd '):
            if sum(c.startswith('getent passwd ') for c, _ in self.commands) == 1:
                return self.lookup
            return ExecResult(0, 'wgoctopus:x:1000:1001::/srv/custom:/bin/bash\n', '')
        return ExecResult(0, '', '')


def install(executor):
    asyncio.run(_install_user(SimpleNamespace(executor=executor), 'wgoctopus', 'ssh-ed25519 key\n'))


def test_staged_sudoers_script(tmp_path):
    import os
    import subprocess

    from wgoctopus_orch.provision_steps import _sudoers_install_script

    bindir = tmp_path / 'bin'
    bindir.mkdir()
    visudo = bindir / 'visudo'
    visudo.write_text('#!/bin/sh\n[ "$1" = -cf ] && [ -f "$2" ] || exit 2\nexit "${FAIL_VISUDO:-0}"\n')
    visudo.chmod(0o755)
    # Model root ownership while checking the actual file mode.
    stat = bindir / 'stat'
    stat.write_text('#!/bin/sh\nmode=$(/usr/bin/stat -c %a "$3") || exit\nprintf "0:0:%s\n" "$mode"\n')
    stat.chmod(0o755)
    policy_dir = tmp_path / 'sudoers with spaces'
    policy_dir.mkdir()
    existing = policy_dir / 'wgoctopus'
    existing.write_text('admin policy\n')
    script = _sudoers_install_script('wgoctopus', str(policy_dir))
    env = {**os.environ, 'PATH': f'{bindir}:{os.environ["PATH"]}'}

    def run(fail='0'):
        return subprocess.run(['sh', '-ec', script], check=False, capture_output=True,
                              env={**env, 'FAIL_VISUDO': fail})

    assert run('1').returncode != 0
    assert list(policy_dir.iterdir()) == [existing]
    assert run().returncode == 0
    managed = policy_dir / 'wgoctopus-wgoctopus'
    assert managed.read_text() == 'wgoctopus ALL=(ALL) NOPASSWD:ALL\n'
    assert managed.stat().st_mode & 0o777 == 0o440
    inode = managed.stat().st_ino
    assert run().returncode == 0
    assert managed.stat().st_ino == inode
    managed.chmod(0o640)
    assert run().returncode != 0
    managed.chmod(0o640)
    managed.write_text('different policy\n')
    managed.chmod(0o440)
    result = run()
    assert result.returncode != 0
    assert b'sudoers collision' in result.stderr
    assert existing.read_text() == 'admin policy\n'
    assert managed.read_text() == 'different policy\n'
    assert managed.stat().st_ino == inode
    assert set(policy_dir.iterdir()) == {existing, managed}


def test_install_invokes_helper_with_key():
    executor = FakeExecutor(ExecResult(2, '', ''))
    install(executor)
    assert len(executor.commands) == 1
    command, kwargs = executor.commands[0]
    assert command.startswith('python3 -c ')
    assert 'install_management(sys.argv[1], sys.stdin.buffer.read())' in command
    assert kwargs['stdin'] == b'ssh-ed25519 key\n'


@pytest.fixture
def first_install(tmp_path, monkeypatch):
    import os
    from wgoctopus_orch import provision_key_install as helper

    parent = tmp_path / 'custom'
    parent.mkdir()
    home = parent / 'wgoctopus'
    account = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid(), pw_dir=str(home))
    commands = []
    created = False
    original_fstat = os.fstat

    def fake_fstat(fd):
        info = original_fstat(fd)
        path = os.readlink(f'/proc/self/fd/{fd}')
        if path in ('/', '/tmp') or (path.startswith('/tmp/') and not path.startswith(str(home))):
            values = list(info)
            values[4] = 0
            if path == '/tmp':
                values[0] &= ~0o022
            return os.stat_result(values)
        return info

    def getpwnam(name):
        assert name == 'wgoctopus'
        if not created:
            raise KeyError(name)
        return account

    def run(args, **kwargs):
        nonlocal created
        if args[0] == 'openssl':
            assert args == ['openssl', 'passwd', '-6', '-stdin']
            assert len(kwargs['input'].strip()) >= 40
            return SimpleNamespace(stdout=b'$6$salt$' + b'A' * 86 + b'\n')
        if args[0] == 'chpasswd':
            assert args == ['chpasswd', '-e']
            assert kwargs['input'] == b'wgoctopus:$6$salt$' + b'A' * 86 + b'\n'
            return SimpleNamespace(returncode=0)
        commands.append((args, kwargs))
        assert args == ['useradd', '-m', '-s', '/bin/bash', '--', 'wgoctopus']
        assert kwargs == {'check': True}
        if not os.path.lexists(home):
            home.mkdir(mode=0o700)
        created = True

    monkeypatch.setattr(helper.shutil, 'which', lambda command: '/bin/' + command)
    monkeypatch.setattr(helper.pwd, 'getpwnam', getpwnam)
    monkeypatch.setattr(helper.pwd, 'getpwuid', lambda uid: account)
    monkeypatch.setattr(helper.subprocess, 'run', run)
    monkeypatch.setattr(helper.os, 'fstat', fake_fstat)
    return helper, parent, commands, account


def test_first_creation_preserves_keys_and_retry(first_install):
    helper, parent, commands, _ = first_install
    foreign = parent / 'foreign'
    foreign.write_text('admin state')
    helper.create('wgoctopus', b'ssh-ed25519 first\n')
    keys = parent / 'wgoctopus/.ssh/authorized_keys'
    helper.create('wgoctopus', b'ssh-ed25519 second\n')
    helper.create('wgoctopus', b'ssh-ed25519 first\n')
    assert keys.read_bytes() == b'ssh-ed25519 first\nssh-ed25519 second\n'
    assert foreign.read_text() == 'admin state'
    assert len(commands) == 1


def test_existing_key_without_newline_preserved(first_install):
    helper, parent, _, _ = first_install
    helper.create('wgoctopus', b'first')
    keys = parent / 'wgoctopus/.ssh/authorized_keys'
    keys.write_bytes(b'old key without newline')
    helper.create('wgoctopus', b'new key')
    assert keys.read_bytes() == b'old key without newline\nnew key\n'


def test_unsafe_ancestor_rejected(first_install):
    helper, parent, _, _ = first_install
    parent.chmod(0o777)
    with pytest.raises(ValueError, match='ancestor'):
        helper.create('wgoctopus', b'key\n')
    assert not (parent / 'wgoctopus/.ssh').exists()


def test_key_sync_failure_propagates_and_retry(first_install, monkeypatch):
    helper, parent, commands, _ = first_install
    original = helper.os.fsync
    monkeypatch.setattr(helper.os, 'fsync', lambda fd: (_ for _ in ()).throw(OSError('key sync failed')))
    with pytest.raises(OSError, match='key sync failed'):
        helper.create('wgoctopus', b'key\n')
    monkeypatch.setattr(helper.os, 'fsync', original)
    helper.create('wgoctopus', b'key\n')
    assert (parent / 'wgoctopus/.ssh/authorized_keys').read_bytes() == b'key\n'
    assert len(commands) == 1


def test_symlink_home_collision_is_untouched(first_install):
    helper, parent, _, _ = first_install
    victim = parent / 'victim'
    victim.mkdir()
    (victim / 'file').write_text('unchanged')
    (parent / 'wgoctopus').symlink_to(victim)
    with pytest.raises(OSError):
        helper.create('wgoctopus', b'key\n')
    assert (victim / 'file').read_text() == 'unchanged'
    assert not (victim / '.ssh').exists()


@pytest.mark.parametrize('collision', ['ssh', 'keys', 'hardlink'])
def test_existing_home_collisions_rejected(first_install, collision):
    helper, parent, _, _ = first_install
    home = parent / 'wgoctopus'
    home.mkdir(mode=0o700)
    victim = parent / 'victim'
    victim.write_text('unchanged')
    victim.chmod(0o600)
    ssh = home / '.ssh'
    if collision == 'ssh':
        ssh.symlink_to(victim)
    else:
        ssh.mkdir(mode=0o700)
        keys = ssh / 'authorized_keys'
        if collision == 'keys':
            keys.symlink_to(victim)
        else:
            import os
            os.link(victim, keys)
    with pytest.raises((OSError, ValueError)):
        helper.create('wgoctopus', b'key\n')
    assert victim.read_text() == 'unchanged'


def test_mismatched_account_identity_rejected(first_install, monkeypatch):
    helper, parent, _, _ = first_install
    monkeypatch.setattr(helper.pwd, 'getpwuid', lambda uid: None)
    with pytest.raises(ValueError, match='identity'):
        helper.create('wgoctopus', b'key\n')
    assert not (parent / 'wgoctopus/.ssh').exists()


@pytest.mark.parametrize('key', [b'', b'first\nsecond', b'key\r', b'key\0'])
def test_invalid_key_rejected_before_account_creation(first_install, key):
    helper, _, commands, _ = first_install
    with pytest.raises(ValueError, match='key'):
        helper.create('wgoctopus', key)
    assert not commands


@pytest.fixture
def management_install(first_install, tmp_path, monkeypatch):
    import os

    helper, parent, commands, account = first_install
    policy_dir = tmp_path / 'sudoers'
    policy_dir.mkdir()
    original_fstat = os.fstat
    original_run = helper.subprocess.run

    def fake_fstat(fd):
        info = original_fstat(fd)
        path = os.readlink(f'/proc/self/fd/{fd}')
        if path == str(policy_dir) or path.startswith(str(policy_dir) + '/'):
            values = list(info)
            values[4:6] = [0, 0]
            return os.stat_result(values)
        return info

    def run(args, **kwargs):
        if args[0] == 'visudo':
            commands.append((args, kwargs))
            assert args[1] == '-cf'
            assert Path(args[2]).read_bytes() == b'wgoctopus ALL=(ALL) NOPASSWD:ALL\n'
            assert kwargs == {'check': True}
            return
        return original_run(args, **kwargs)

    from pathlib import Path
    monkeypatch.setattr(helper.os, 'fstat', fake_fstat)
    monkeypatch.setattr(helper.subprocess, 'run', run)
    return helper, parent, policy_dir, commands


def test_management_first_install(management_install):
    helper, parent, policy_dir, commands = management_install
    helper.install_management('wgoctopus', b'first key\n', str(policy_dir))
    assert (parent / 'wgoctopus/.ssh/authorized_keys').read_bytes() == b'first key\n'
    policy = policy_dir / 'wgoctopus-wgoctopus'
    assert policy.read_bytes() == b'wgoctopus ALL=(ALL) NOPASSWD:ALL\n'
    assert policy.stat().st_mode & 0o777 == 0o440
    assert [args[0] for args, _ in commands] == ['useradd', 'visudo']
    assert list(policy_dir.iterdir()) == [policy]


def test_management_existing_account_without_policy_refused(management_install):
    helper, parent, policy_dir, commands = management_install
    helper.create('wgoctopus', b'existing key\n')
    keys = parent / 'wgoctopus/.ssh/authorized_keys'
    before = keys.read_bytes()
    with pytest.raises(ValueError, match='lacks trusted sudo policy'):
        helper.install_management('wgoctopus', b'new key\n', str(policy_dir))
    assert keys.read_bytes() == before
    assert not list(policy_dir.iterdir())
    assert [args[0] for args, _ in commands] == ['useradd']


def test_management_trusted_policy_retry(management_install):
    helper, parent, policy_dir, commands = management_install
    helper.install_management('wgoctopus', b'first key\n', str(policy_dir))
    policy = policy_dir / 'wgoctopus-wgoctopus'
    inode = policy.stat().st_ino
    helper.install_management('wgoctopus', b'first key\n', str(policy_dir))
    helper.install_management('wgoctopus', b'second key\n', str(policy_dir))
    assert (parent / 'wgoctopus/.ssh/authorized_keys').read_bytes() == b'first key\nsecond key\n'
    assert policy.read_bytes() == b'wgoctopus ALL=(ALL) NOPASSWD:ALL\n'
    assert policy.stat().st_ino == inode
    assert [args[0] for args, _ in commands] == ['useradd', 'visudo']


def test_management_mismatched_policy_refused(management_install):
    helper, parent, policy_dir, commands = management_install
    helper.create('wgoctopus', b'existing key\n')
    keys = parent / 'wgoctopus/.ssh/authorized_keys'
    policy = policy_dir / 'wgoctopus-wgoctopus'
    policy.write_bytes(b'different policy\n')
    policy.chmod(0o440)
    inode = policy.stat().st_ino
    with pytest.raises(ValueError, match='sudoers collision'):
        helper.install_management('wgoctopus', b'new key\n', str(policy_dir))
    assert keys.read_bytes() == b'existing key\n'
    assert policy.read_bytes() == b'different policy\n'
    assert policy.stat().st_ino == inode
    assert [args[0] for args, _ in commands] == ['useradd']


def test_password_generation_failure_does_not_create_account(monkeypatch):
    from wgoctopus_orch import provision_key_install as helper

    monkeypatch.setattr(helper.shutil, 'which', lambda command: '/bin/' + command)
    monkeypatch.setattr(helper.secrets, 'token_urlsafe', lambda _: (_ for _ in ()).throw(OSError('entropy unavailable')))
    monkeypatch.setattr(helper.subprocess, 'run', lambda *a, **k: pytest.fail('unexpected subprocess'))
    with pytest.raises(OSError, match='entropy unavailable'):
        helper.create_account('wgoctopus')


@pytest.mark.parametrize('result', ['error', 'invalid'])
def test_password_hash_failure_does_not_create_account(monkeypatch, result):
    import subprocess
    from wgoctopus_orch import provision_key_install as helper

    commands = []
    def run(args, **kwargs):
        commands.append(args)
        if result == 'error':
            raise subprocess.CalledProcessError(1, args)
        return SimpleNamespace(stdout=b'invalid hash\n')

    monkeypatch.setattr(helper.shutil, 'which', lambda command: '/bin/' + command)
    monkeypatch.setattr(helper.subprocess, 'run', run)
    with pytest.raises(ValueError):
        helper.create_account('wgoctopus')
    assert commands == [['openssl', 'passwd', '-6', '-stdin']]


def test_existing_locked_management_retry_does_not_modify_password(management_install, monkeypatch):
    helper, parent, policy_dir, commands = management_install
    helper.install_management('wgoctopus', b'first key\n', str(policy_dir))
    foreign = parent / 'foreign'
    foreign.write_text('unchanged')
    monkeypatch.setattr(helper, 'create_account', lambda name: pytest.fail('existing account password changed'))
    helper.install_management('wgoctopus', b'second key\n', str(policy_dir))
    assert (parent / 'wgoctopus/.ssh/authorized_keys').read_bytes() == b'first key\nsecond key\n'
    assert foreign.read_text() == 'unchanged'
    assert [args[0] for args, _ in commands] == ['useradd', 'visudo']


@pytest.mark.parametrize('missing', ['openssl', 'useradd', 'chpasswd', 'visudo'])
def test_missing_dependency_before_account_creation(management_install, monkeypatch, missing):
    helper, parent, policy_dir, commands = management_install
    monkeypatch.setattr(helper.shutil, 'which', lambda command: None if command == missing else '/bin/' + command)
    with pytest.raises(ValueError, match='required command unavailable'):
        helper.install_management('wgoctopus', b'key', str(policy_dir))
    assert commands == []
    assert not (parent / 'wgoctopus').exists()
    assert not list(policy_dir.iterdir())


@pytest.mark.parametrize('key', [b'', b'\n', b'bad\nkey'])
def test_management_invalid_key_before_creation(management_install, key):
    helper, parent, policy_dir, commands = management_install
    with pytest.raises(ValueError, match='invalid authorized key'):
        helper.install_management('wgoctopus', key, str(policy_dir))
    assert not commands
    assert not (parent / 'wgoctopus').exists()
    assert not list(policy_dir.iterdir())


def test_chpasswd_failure_is_sanitized_and_stops_install(management_install, monkeypatch):
    import subprocess
    import traceback

    helper, parent, policy_dir, commands = management_install
    original = helper.subprocess.run
    secret = '$6$salt$' + 'A' * 86

    def run(args, **kwargs):
        if args[0] == 'chpasswd':
            assert args == ['chpasswd', '-e']
            assert kwargs['input'] == ('wgoctopus:' + secret + '\n').encode()
            raise subprocess.CalledProcessError(1, args, output=secret, stderr=secret)
        return original(args, **kwargs)

    monkeypatch.setattr(helper.subprocess, 'run', run)
    with pytest.raises(ValueError, match='manual intervention required') as error:
        helper.install_management('wgoctopus', b'key', str(policy_dir))
    assert secret not in ''.join(traceback.format_exception(error.value))
    assert [args[0] for args, _ in commands] == ['useradd']
    assert (parent / 'wgoctopus').exists()
    assert not (parent / 'wgoctopus/.ssh').exists()
    assert not list(policy_dir.iterdir())
