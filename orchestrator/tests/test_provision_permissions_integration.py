"""Run only in a disposable, privileged container or VM.

Set WGOCTOPUS_DISPOSABLE_PERMISSION_TESTS=1 and run as root. The test
requires WGOCTOPUS_PERMISSION_TEST_ROOT to name a safe, traversable base.
It never invokes account management commands or modifies the account database.
"""

import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from wgoctopus_orch import provision_key_install as helper

pytestmark = pytest.mark.skipif(
    os.environ.get('WGOCTOPUS_DISPOSABLE_PERMISSION_TESTS') != '1' or os.geteuid() != 0,
    reason='requires opt-in and root in a disposable privileged container or VM',
)


def actor(code, *paths):
    def drop_privileges():
        os.setgroups([])
        os.setgid(23456)
        os.setuid(23456)

    return subprocess.run(
        [sys.executable, '-c', code, *map(str, paths)],
        preexec_fn=drop_privileges, capture_output=True, text=True, check=False,
    )


@pytest.fixture
def permission_root():
    configured = os.environ.get('WGOCTOPUS_PERMISSION_TEST_ROOT', '')
    base = Path(configured)
    if not configured or not base.is_absolute() or '..' in base.parts:
        pytest.fail('WGOCTOPUS_PERMISSION_TEST_ROOT must be an absolute safe directory')
    for path in (base, *base.parents):
        try:
            info = path.lstat()
        except OSError as exc:
            pytest.fail(f'cannot inspect permission test base {path}: {exc}')
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022 or not info.st_mode & stat.S_IXOTH):
            pytest.fail(f'unsafe or non-traversable permission test base: {path}')
    with tempfile.TemporaryDirectory(prefix='wgoctopus-', dir=base) as directory:
        path = Path(directory)
        path.chmod(0o755)
        yield path


def setup_helper(tmp_path, monkeypatch):
    parent = tmp_path / 'homes'
    parent.mkdir(mode=0o755)
    commands = []
    home = parent / 'newaccount'
    account = {'exists': False}
    original_run = subprocess.run
    original_create = helper.create

    def run(args, **kwargs):
        if args[:2] == ['getent', 'passwd']:
            return subprocess.CompletedProcess(args, 0 if account['exists'] else 2, stdout='', stderr='')
        return original_run(args, **kwargs)

    def create(name, key):
        return original_create(name, key, state_root=str(tmp_path / 'state'))

    monkeypatch.setattr(helper.subprocess, 'run', run)
    monkeypatch.setattr(helper, 'create', create)

    def command(*args):
        commands.append(args)
        if args == ('useradd', '-D'):
            return f'HOME={parent}\n'
        if args[0] == 'useradd':
            account['exists'] = True
        if args[:2] == ('getent', 'passwd'):
            return f'newaccount:x:23456:23456::{home}:/usr/sbin/nologin\n'
        if args[0] == 'usermod':
            assert home.stat().st_uid == 23456
            assert (home / '.ssh').stat().st_uid == 23456
            assert (home / '.ssh/authorized_keys').stat().st_uid == 23456
            assert actor('import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_text())',
                         home / '.ssh/authorized_keys').returncode == 0
        return ''

    monkeypatch.setattr(helper, 'command', command)
    return parent, home, commands


def test_real_permissions_and_activation_order(permission_root, monkeypatch):
    parent, home, commands = setup_helper(permission_root, monkeypatch)
    foreign = parent / 'foreign'
    foreign.write_text('unchanged')
    original_fsync = os.fsync
    observations = []

    def observe_fsync(fd):
        if os.path.realpath(f'/proc/self/fd/{fd}') == str(home / '.ssh/authorized_keys'):
            assert home.stat().st_uid == 0
            for code, paths in (
                ('import pathlib,sys; pathlib.Path(sys.argv[1]).read_bytes()',
                 (home / '.ssh/authorized_keys',)),
                ('import os,sys; os.rename(sys.argv[1], sys.argv[2])',
                 (home, parent / 'stolen')),
            ):
                result = actor(code, *paths)
                assert result.returncode != 0 and 'PermissionError' in result.stderr
            observations.append(True)
        original_fsync(fd)

    monkeypatch.setattr(helper.os, 'fsync', observe_fsync)
    helper.create('newaccount', b'ssh-ed25519 key\n')
    assert observations == [True]
    assert commands[-1][0] == 'usermod'
    assert foreign.read_text() == 'unchanged'
    for path, mode in ((home, 0o700), (home / '.ssh', 0o700),
                       (home / '.ssh/authorized_keys', 0o600)):
        assert path.stat().st_uid == path.stat().st_gid == 23456
        assert stat.S_IMODE(path.stat().st_mode) == mode


def test_real_failure_does_not_activate(permission_root, monkeypatch):
    parent, home, commands = setup_helper(permission_root, monkeypatch)
    foreign = parent / 'foreign'
    foreign.write_text('unchanged')
    original_fsync = os.fsync

    def fail_key_sync(fd):
        if os.path.realpath(f'/proc/self/fd/{fd}') == str(home / '.ssh/authorized_keys'):
            raise OSError('injected key sync failure')
        original_fsync(fd)

    monkeypatch.setattr(helper.os, 'fsync', fail_key_sync)
    with pytest.raises(OSError, match='injected key sync failure'):
        helper.create('newaccount', b'key\n')
    assert home.stat().st_uid == 0
    assert not any(command[0] == 'usermod' for command in commands)
    assert foreign.read_text() == 'unchanged'


def test_real_pending_retry_reuses_account(permission_root, monkeypatch):
    _parent, home, commands = setup_helper(permission_root, monkeypatch)
    original_publish = helper.publish_state

    def fail_before_handoff(directory, name, record):
        if record['phase'] == 'handoff':
            raise OSError('injected before handoff')
        original_publish(directory, name, record)

    monkeypatch.setattr(helper, 'publish_state', fail_before_handoff)
    with pytest.raises(OSError, match='injected before handoff'):
        helper.create('newaccount', b'ssh-ed25519 key\n')
    assert home.stat().st_uid == 0
    assert list(home.iterdir()) == []
    assert actor('import os,sys; os.listdir(sys.argv[1])', home).returncode != 0
    monkeypatch.setattr(helper, 'publish_state', original_publish)
    helper.create('newaccount', b'ssh-ed25519 key\n')
    assert sum(command[0] == 'useradd' and command != ('useradd', '-D') for command in commands) == 1
    assert home.stat().st_uid == 23456
    assert actor('import pathlib,sys; pathlib.Path(sys.argv[1]).read_bytes()',
                 home / '.ssh/authorized_keys').returncode == 0
