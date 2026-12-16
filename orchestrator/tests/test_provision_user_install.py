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
    visudo.write_text('#!/bin/sh\nexit "${FAIL_VISUDO:-0}"\n')
    visudo.chmod(0o755)
    policy_dir = tmp_path / 'sudoers'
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
    assert run().returncode != 0
    assert existing.read_text() == 'admin policy\n'
    assert managed.read_text() == 'wgoctopus ALL=(ALL) NOPASSWD:ALL\n'
    assert len(list(policy_dir.iterdir())) == 2


def test_install_invokes_helper_and_sudoers():
    executor = FakeExecutor(ExecResult(2, '', ''))
    install(executor)
    assert len(executor.commands) == 2
    assert executor.commands[0][0].startswith('python3 -c ')
    assert '/etc/sudoers.d/wgoctopus-wgoctopus' in executor.commands[1][0]


@pytest.fixture
def first_install(tmp_path, monkeypatch):
    import os

    from wgoctopus_orch import provision_key_install as helper

    parent = tmp_path / 'custom'
    parent.mkdir()
    commands = []
    original_fstat = os.fstat

    def fake_fstat(fd):
        info = original_fstat(fd)
        values = list(info)
        values[4] = 0
        if os.readlink(f'/proc/self/fd/{fd}') == '/tmp':
            values[0] &= ~0o022
        return os.stat_result(values)

    def command(*args):
        commands.append(args)
        if args == ('useradd', '-D'):
            return f'HOME={parent}\n'
        if args[:2] == ('getent', 'passwd'):
            return f'wgoctopus:x:1000:1001::{parent}/wgoctopus:/usr/sbin/nologin\n'
        return ''

    state = tmp_path / 'state'
    created = False
    original_create = helper.create
    original_run = helper.subprocess.run
    original_command = command

    def run(args, **kwargs):
        if args[:2] == ['getent', 'passwd']:
            return SimpleNamespace(returncode=0 if created else 2,
                                   stdout='record' if created else '', stderr='')
        return original_run(args, **kwargs)

    def account_command(*args):
        nonlocal created
        result = original_command(*args)
        if args[0] == 'useradd' and args[1] != '-D':
            created = True
        return result

    monkeypatch.setattr(helper, 'create', lambda name, key: original_create(name, key, str(state)))
    monkeypatch.setattr(helper.subprocess, 'run', run)
    monkeypatch.setattr(helper.os, 'fstat', fake_fstat)
    monkeypatch.setattr(helper.os, 'fchown', lambda *args: None)
    monkeypatch.setattr(helper, 'command', account_command)
    return helper, parent, commands


def test_first_creation_and_retry_refused(first_install):
    helper, parent, commands = first_install
    foreign = parent / 'foreign'
    foreign.write_text('admin state')
    helper.create('wgoctopus', b'ssh-ed25519 key\n')
    assert (parent / 'wgoctopus/.ssh/authorized_keys').read_bytes() == b'ssh-ed25519 key\n'
    assert foreign.read_text() == 'admin state'
    assert commands[-1][0] == 'usermod'
    with pytest.raises(ValueError, match="nonretryable"):
        helper.create('wgoctopus', b'ssh-ed25519 key\n')


def test_existing_home_not_adopted(first_install):
    helper, parent, commands = first_install
    home = parent / 'wgoctopus'
    home.mkdir(mode=0o777)
    (home / 'foreign').write_text('unchanged')
    with pytest.raises(FileExistsError):
        helper.create('wgoctopus', b'key\n')
    assert (home / 'foreign').read_text() == 'unchanged'
    assert all(c[0] != 'useradd' or c[1] == '-D' for c in commands)


def test_unsafe_ancestor_rejected(first_install):
    helper, parent, commands = first_install
    parent.chmod(0o777)
    with pytest.raises(ValueError, match='ancestor'):
        helper.create('wgoctopus', b'key\n')
    assert not (parent / 'wgoctopus').exists()
    assert all(c[0] != 'useradd' or c[1] == '-D' for c in commands)


def test_key_failure_never_enables(first_install, monkeypatch):
    helper, _parent, commands = first_install
    original = helper.os.fsync

    def fail_on_key(fd):
        import stat
        if stat.S_ISREG(helper.os.fstat(fd).st_mode):
            raise OSError('key sync failed')
        original(fd)

    monkeypatch.setattr(helper.os, 'fsync', fail_on_key)
    with pytest.raises(OSError, match='key sync failed'):
        helper.create('wgoctopus', b'key\n')
    assert not any(c[0] == 'usermod' for c in commands)


def test_symlink_home_collision_is_untouched(first_install):
    helper, parent, commands = first_install
    victim = parent / 'victim'
    victim.mkdir()
    (victim / 'file').write_text('unchanged')
    (parent / 'wgoctopus').symlink_to(victim)
    with pytest.raises(FileExistsError):
        helper.create('wgoctopus', b'key\n')
    assert (victim / 'file').read_text() == 'unchanged'
    assert not any(c[0] == 'usermod' for c in commands)


def test_mismatched_created_record_fails_before_publication(first_install, monkeypatch):
    helper, parent, commands = first_install
    original = helper.command

    def mismatched(*args):
        if args[:2] == ('getent', 'passwd'):
            return f'wgoctopus:x:1000:1001::{parent}/foreign:/bin/bash\n'
        return original(*args)

    monkeypatch.setattr(helper, 'command', mismatched)
    with pytest.raises(ValueError, match='passwd record'):
        helper.create('wgoctopus', b'key\n')
    assert not (parent / 'wgoctopus/.ssh').exists()
    assert not any(c[0] == 'usermod' for c in commands)


@pytest.mark.parametrize('record', [
    '',
    'wgoctopus:x:0:1::{home}:/usr/sbin/nologin\n',
    'wgoctopus:x:1:2::{parent}/../wgoctopus:/usr/sbin/nologin\n',
    'other:x:1:2::{home}:/usr/sbin/nologin\n',
])
def test_malformed_created_record_rejected(first_install, monkeypatch, record):
    helper, parent, commands = first_install
    original = helper.command

    def malformed(*args):
        if args[:2] == ('getent', 'passwd'):
            return record.format(parent=parent, home=parent / 'wgoctopus')
        return original(*args)

    monkeypatch.setattr(helper, 'command', malformed)
    with pytest.raises(ValueError, match='passwd record'):
        helper.create('wgoctopus', b'key\n')
    assert not (parent / 'wgoctopus/.ssh').exists()
    assert not any(c[0] == 'usermod' for c in commands)


@pytest.mark.parametrize('collision', ['file', 'ssh', 'keys'])
def test_existing_home_collisions_rejected(first_install, collision):
    helper, parent, commands = first_install
    home = parent / 'wgoctopus'
    victim = parent / 'victim'
    victim.write_text('unchanged')
    if collision == 'file':
        home.write_text('existing home')
    else:
        home.mkdir()
        ssh = home / '.ssh'
        if collision == 'ssh':
            ssh.symlink_to(victim)
        else:
            ssh.mkdir()
            (ssh / 'authorized_keys').symlink_to(victim)
    with pytest.raises(FileExistsError):
        helper.create('wgoctopus', b'key\n')
    assert victim.read_text() == 'unchanged'
    assert not any(c[0] == 'usermod' for c in commands)
    assert all(c[0] != 'useradd' or c[1] == '-D' for c in commands)


def test_pending_retry_and_key_mismatch(first_install, monkeypatch):
    helper, parent, commands = first_install
    publish = helper.publish_state

    def interrupted(directory, name, record):
        if record['phase'] == 'handoff':
            raise OSError('interrupted before handoff')
        publish(directory, name, record)

    monkeypatch.setattr(helper, 'publish_state', interrupted)
    with pytest.raises(OSError, match='interrupted'):
        helper.create('wgoctopus', b'key\n')
    assert not (parent / 'wgoctopus/.ssh').exists()
    monkeypatch.setattr(helper, 'publish_state', publish)
    with pytest.raises(ValueError, match='journal mismatch'):
        helper.create('wgoctopus', b'other key\n')
    assert not (parent / 'wgoctopus/.ssh').exists()
    helper.create('wgoctopus', b'key\n')
    assert (parent / 'wgoctopus/.ssh/authorized_keys').read_bytes() == b'key\n'
    assert sum(c[0] == 'useradd' and c[1] != '-D' for c in commands) == 1


def test_existing_foreign_account_is_refused(first_install, monkeypatch):
    helper, parent, commands = first_install
    original = helper.subprocess.run

    def lookup(args, **kwargs):
        if args[:2] == ['getent', 'passwd']:
            return SimpleNamespace(returncode=0, stdout='foreign account', stderr='')
        return original(args, **kwargs)

    monkeypatch.setattr(helper.subprocess, 'run', lookup)
    with pytest.raises(ValueError, match='lacks pending ownership proof'):
        helper.create('wgoctopus', b'key\n')
    assert not (parent / 'wgoctopus').exists()
    assert not any(c[0] == 'usermod' for c in commands)
