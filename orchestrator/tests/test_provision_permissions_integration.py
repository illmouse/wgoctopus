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
    from types import SimpleNamespace

    parent = tmp_path / 'homes'
    parent.mkdir(mode=0o755)
    home = parent / 'newaccount'
    account = SimpleNamespace(pw_uid=23456, pw_gid=23456, pw_dir=str(home))
    commands = []
    created = False
    original_run = subprocess.run

    def getpwnam(name):
        assert name == 'newaccount'
        if not created:
            raise KeyError(name)
        return account

    def run(args, **kwargs):
        nonlocal created
        if not args or args[0] != 'useradd':
            return original_run(args, **kwargs)
        assert args == ['useradd', '-m', '-s', '/bin/bash', '-p', '*', '--', 'newaccount']
        assert kwargs == {'check': True}
        commands.append(args)
        home.mkdir(mode=0o700)
        os.chown(home, 23456, 23456)
        created = True

    monkeypatch.setattr(helper.pwd, 'getpwnam', getpwnam)
    monkeypatch.setattr(helper.pwd, 'getpwuid', lambda uid: account)
    monkeypatch.setattr(helper.subprocess, 'run', run)
    return parent, home, commands


def test_real_permissions_and_retry(permission_root, monkeypatch):
    parent, home, commands = setup_helper(permission_root, monkeypatch)
    foreign = parent / 'foreign'
    foreign.write_text('unchanged')
    helper.create('newaccount', b'ssh-ed25519 first\n')
    helper.create('newaccount', b'ssh-ed25519 second\n')
    helper.create('newaccount', b'ssh-ed25519 first\n')
    keys = home / '.ssh/authorized_keys'
    assert keys.read_bytes() == b'ssh-ed25519 first\nssh-ed25519 second\n'
    assert len(commands) == 1
    assert foreign.read_text() == 'unchanged'
    for path, mode in ((home, 0o700), (home / '.ssh', 0o700), (keys, 0o600)):
        assert path.stat().st_uid == path.stat().st_gid == 23456
        assert stat.S_IMODE(path.stat().st_mode) == mode
    assert actor('import pathlib,sys; pathlib.Path(sys.argv[1]).read_bytes()', keys).returncode == 0


def test_management_policy_and_unprivileged_access(permission_root, monkeypatch):
    _parent, home, commands = setup_helper(permission_root, monkeypatch)
    policy_dir = permission_root / 'sudoers.d'
    policy_dir.mkdir(mode=0o755)
    original_run = subprocess.run

    def run(args, **kwargs):
        if args[0] == 'visudo':
            assert args[1] == '-cf'
            assert Path(args[2]).read_text() == 'newaccount ALL=(ALL) NOPASSWD:ALL\n'
            return subprocess.CompletedProcess(args, 0)
        return original_run(args, **kwargs)

    monkeypatch.setattr(helper.subprocess, 'run', run)
    helper.install_management('newaccount', b'key\n', str(policy_dir))
    helper.install_management('newaccount', b'key\n', str(policy_dir))
    policy = policy_dir / 'wgoctopus-newaccount'
    assert policy.read_text() == 'newaccount ALL=(ALL) NOPASSWD:ALL\n'
    assert (policy.stat().st_uid, policy.stat().st_gid, stat.S_IMODE(policy.stat().st_mode)) == (0, 0, 0o440)
    assert len(commands) == 1
    assert actor('import pathlib,sys; pathlib.Path(sys.argv[1]).write_text("bad")', policy).returncode != 0
    assert (home / '.ssh/authorized_keys').read_bytes() == b'key\n'
