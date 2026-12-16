import os
import tempfile
from pathlib import Path

import asyncssh
import pytest

from wgoctopus_orch import provision_cleanup_local as local


@pytest.fixture
def fixture(monkeypatch):
    real_fstat = os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        values = list(info)
        if info.st_uid == os.getuid():
            values[4] = 0
            values[5] = 0
            if Path(os.readlink(f'/proc/self/fd/{fd}')) in Path.home().parents:
                values[0] &= ~0o022
        return os.stat_result(values)

    monkeypatch.setattr(os, 'fstat', fstat)
    with tempfile.TemporaryDirectory(dir=Path.home()) as root:
        root = Path(root)
        target = root / 'authorized_keys'
        bootstrap = asyncssh.generate_private_key('ssh-ed25519').export_public_key()
        management = asyncssh.generate_private_key('ssh-ed25519').export_public_key()
        target.write_bytes(bootstrap + management)
        target.chmod(0o600)
        yield root / 'state', 'alice', target, bootstrap, management


def test_guarded_target_read_boundaries(fixture):
    from wgoctopus_orch import provision_cleanup_core as core

    target = fixture[2]
    target.write_bytes(b'x' * 48000)
    with core._target(target) as (_, _, _, content):
        assert content == b'x' * 48000
    target.write_bytes(b'x' * 48001)
    with pytest.raises(core.CleanupRefused, match='too large'), core._target(target):
        pass


def test_apply_retry_rollback(fixture):
    state, account, target, _bootstrap, management = fixture
    before = target.read_bytes()
    assert local.prepare(*fixture) == 'prepared'
    assert local.apply(*fixture) == 'applied'
    assert target.read_bytes() == management
    assert local.apply(*fixture) == 'already_applied'
    assert local.rollback(*fixture) == 'restored'
    assert target.read_bytes() == before
    assert local.rollback(*fixture) == 'already_restored'
    assert (state / (account + '.json')).stat().st_mode & 0o777 == 0o600


def test_drift_and_missing_journal(fixture):
    target = fixture[2]
    with pytest.raises(local.CleanupRefused):
        local.apply(*fixture)
    local.prepare(*fixture)
    target.write_bytes(b'foreign')
    for action in (local.apply, local.rollback):
        with pytest.raises(local.CleanupRefused):
            action(*fixture)
    assert target.read_bytes() == b'foreign'


def test_symlink_refused(fixture):
    target = fixture[2]
    target.unlink()
    target.symlink_to('/dev/null')
    with pytest.raises(OSError):
        local.prepare(*fixture)


@pytest.mark.parametrize('operation', ['apply', 'rollback'])
def test_fsync_contains_replacement_before_rename(fixture, monkeypatch, operation):
    local.prepare(*fixture)
    if operation == 'rollback':
        local.apply(*fixture)
    expected = fixture[3] + fixture[4] if operation == 'rollback' else fixture[4]
    real_fsync, real_replace = os.fsync, os.replace
    events = []

    def fsync(fd):
        path = os.readlink(f'/proc/self/fd/{fd}')
        if '/.cleanup-' in path:
            with open(path, 'rb') as stream:
                assert stream.read() == expected
            events.append('file')
        elif path == str(fixture[2].parent):
            events.append('directory')
        return real_fsync(fd)

    def replace(src, dst, **kwargs):
        if src.startswith('.cleanup-'):
            events.append('rename')
        return real_replace(src, dst, **kwargs)

    monkeypatch.setattr(os, 'fsync', fsync)
    monkeypatch.setattr(os, 'replace', replace)
    getattr(local, operation)(*fixture)
    assert events[-3:] == ['file', 'rename', 'directory']


@pytest.mark.parametrize('operation', ['apply', 'rollback'])
def test_retry_syncs_directory_after_rename_failure(fixture, monkeypatch, operation):
    local.prepare(*fixture)
    if operation == 'rollback':
        local.apply(*fixture)
    real_fsync = os.fsync
    calls = []

    def fsync(fd):
        if os.readlink(f'/proc/self/fd/{fd}') == str(fixture[2].parent):
            calls.append('directory')
            if len(calls) == 3:
                raise OSError('injected directory fsync failure')
        return real_fsync(fd)

    monkeypatch.setattr(os, 'fsync', fsync)
    with pytest.raises(OSError, match='injected'):
        getattr(local, operation)(*fixture)
    assert getattr(local, operation)(*fixture).startswith('already_')
    assert len(calls) == 6


def test_target_xattrs_refused(fixture, monkeypatch):
    real_listxattr = os.listxattr

    def listxattr(fd):
        if os.readlink(f'/proc/self/fd/{fd}') == str(fixture[2]):
            return ['security.selinux']
        return real_listxattr(fd)

    monkeypatch.setattr(os, 'listxattr', listxattr)
    with pytest.raises(local.CleanupRefused, match='extended attributes'):
        local.prepare(*fixture)


def test_journal_descriptor_acl_refused(fixture, monkeypatch):
    real_listxattr = os.listxattr

    def listxattr(fd):
        if os.readlink(f'/proc/self/fd/{fd}').endswith('/state/.lock'):
            return ['system.posix_acl_access']
        return real_listxattr(fd)

    monkeypatch.setattr(os, 'listxattr', listxattr)
    with pytest.raises(PermissionError, match='ACL'):
        local.prepare(*fixture)


def test_nonroot_target_group_refused(fixture, monkeypatch):
    real_fstat = os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        if os.readlink(f'/proc/self/fd/{fd}') == str(fixture[2]):
            values = list(info)
            values[5] = 1234
            return os.stat_result(values)
        return info

    monkeypatch.setattr(os, 'fstat', fstat)
    with pytest.raises(local.CleanupRefused, match='group'):
        local.prepare(*fixture)


@pytest.mark.parametrize('retry', ['prepare', 'apply'])
def test_journal_rename_sync_failure_blocks_mutation(fixture, monkeypatch, retry):
    state, account, target, *_ = fixture
    before = target.read_bytes()
    real_fsync, real_replace = os.fsync, os.replace
    events = []
    fail = True

    def fsync(fd):
        path = os.readlink(f'/proc/self/fd/{fd}')
        if path == str(state):
            events.append('state_sync')
            if fail:
                raise OSError('injected state sync failure')
        elif path == str(state / (account + '.json')):
            events.append('entry_sync')
        return real_fsync(fd)

    def replace(src, dst, **kwargs):
        if src.startswith('.cleanup-'):
            events.append('target_rename')
        return real_replace(src, dst, **kwargs)

    monkeypatch.setattr(os, 'fsync', fsync)
    monkeypatch.setattr(os, 'replace', replace)
    with pytest.raises(OSError, match='injected'):
        local.prepare(*fixture)
    assert (state / (account + '.json')).exists()
    with pytest.raises(OSError, match='injected'):
        getattr(local, retry)(*fixture)
    assert target.read_bytes() == before
    assert 'target_rename' not in events
    fail = False
    events.clear()
    getattr(local, retry)(*fixture)
    if retry == 'prepare':
        local.apply(*fixture)
    assert events.index('entry_sync') < events.index('state_sync') < events.index('target_rename')
    assert target.read_bytes() == fixture[4]


def test_different_journals_serialize_on_target_parent(fixture, monkeypatch):
    import threading

    second = (fixture[0].parent / 'state2', fixture[1], fixture[2], fixture[4], fixture[3])
    local.prepare(*fixture)
    local.prepare(*second)
    attempts = [threading.Event(), threading.Event()]
    completed = [threading.Event(), threading.Event()]
    results = []
    real_flock = local.fcntl.flock

    def flock(fd, operation):
        name = threading.current_thread().name
        if name in ('0', '1') and operation == local.fcntl.LOCK_EX:
            attempts[int(name)].set()
        return real_flock(fd, operation)

    def run(index, args):
        try:
            results.append(local.apply(*args))
        except local.CleanupRefused as exc:
            results.append(exc)
        finally:
            completed[index].set()

    monkeypatch.setattr(local.fcntl, 'flock', flock)
    threads = [threading.Thread(target=run, args=(i, args), name=str(i))
               for i, args in enumerate((fixture, second))]
    fd = os.open(fixture[2].parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        real_flock(fd, local.fcntl.LOCK_EX)
        for thread in threads:
            thread.start()
        assert all(event.wait(5) for event in attempts)
        assert not any(event.wait(0.2) for event in completed)
    finally:
        real_flock(fd, local.fcntl.LOCK_UN)
        os.close(fd)
        for thread in threads:
            if thread.ident is not None:
                thread.join(5)
    assert all(not thread.is_alive() for thread in threads)
    assert results.count('applied') == 1
    assert sum(isinstance(result, local.CleanupRefused) for result in results) == 1
    assert fixture[2].read_bytes() in (fixture[3], fixture[4])


def test_corrupt_postimage_refused(fixture):
    import json

    local.prepare(*fixture)
    path = fixture[0] / (fixture[1] + '.json')
    record = json.loads(path.read_text())
    record['postimage'] = 'Zm9yZWlnbg=='
    path.write_text(json.dumps(record))
    before = fixture[2].read_bytes()
    with pytest.raises(local.CleanupRefused):
        local.apply(*fixture)
    assert fixture[2].read_bytes() == before


def test_isolated_stdlib_recovery(fixture):
    import subprocess
    import sys

    source = str(Path(__file__).resolve().parents[1] / 'src')
    code = '''
import os, sys
sys.path.insert(0, sys.argv[1])
from wgoctopus_orch import provision_cleanup_core as core
real = os.fstat
def fstat(fd):
    info = real(fd)
    values = list(info)
    if info.st_uid == os.getuid():
        values[4] = values[5] = 0
        if os.readlink(f'/proc/self/fd/{fd}') in os.environ['FIXTURE_ANCESTORS'].split(os.pathsep):
            values[0] &= ~0o022
    return os.stat_result(values)
os.fstat = fstat
import json
pre = open(sys.argv[3], 'rb').read()
post = pre[len(pre)//2:]
identities = [['bootstrap'], ['management']]
assert core._run('prepare', sys.argv[2], 'alice', sys.argv[3], identities, pre, post) == 'prepared'
assert core._run('apply', sys.argv[2], 'alice', sys.argv[3], identities) == 'applied'
assert core._run('apply', sys.argv[2], 'alice', sys.argv[3], identities) == 'already_applied'
assert core._run('rollback', sys.argv[2], 'alice', sys.argv[3], identities) == 'restored'
assert not any(name == 'asyncssh' or name.startswith('asyncssh.') for name in sys.modules)
'''
    subprocess.run([sys.executable, '-I', '-S', '-c', code, source, str(fixture[0]),
                    str(fixture[2])], check=True,
                   env={**os.environ, 'FIXTURE_ANCESTORS': os.pathsep.join(map(str, Path.home().parents))})


def test_legacy_journal_upgrade_before_apply(fixture):
    import json

    local.prepare(*fixture)
    path = fixture[0] / (fixture[1] + '.json')
    record = json.loads(path.read_text())
    del record['postimage']
    path.write_text(json.dumps(record))
    assert local.apply(*fixture) == 'applied'
    assert 'postimage' in json.loads(path.read_text())
    assert local.rollback(*fixture) == 'restored'


def test_unlocked_snapshot_change_refused(fixture, monkeypatch):
    original = local.plan_key_removal

    def change_after_planning(*args):
        result = original(*args)
        fixture[2].write_bytes(b'changed')
        return result

    monkeypatch.setattr(local, 'plan_key_removal', change_after_planning)
    with pytest.raises(local.CleanupRefused, match='changed'):
        local.prepare(*fixture)
    assert fixture[2].read_bytes() == b'changed'
    assert not (fixture[0] / (fixture[1] + '.json')).exists()
