import asyncio
import sqlite3
from pathlib import Path

import pytest

from wgoctopus_orch import backup, scheduled_backup


def test_wal_and_uncommitted_and_retention(tmp_path):
    source = tmp_path / 'live.db'
    url = f'sqlite:///{source}'
    conn = sqlite3.connect(source)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('CREATE TABLE items (value TEXT)')
    conn.execute("INSERT INTO items VALUES ('committed')")
    conn.commit()
    conn.execute("INSERT INTO items VALUES ('uncommitted')")
    directory = tmp_path / 'backups'
    for _ in range(4):
        scheduled_backup.run_backup(url, directory)
    snapshots = sorted(directory.glob('*.db'))
    assert len(snapshots) == 3
    for snapshot in snapshots:
        with sqlite3.connect(snapshot) as copy:
            assert copy.execute('SELECT value FROM items').fetchall() == [('committed',)]
        assert snapshot.stat().st_mode & 0o777 == 0o600
    conn.rollback()
    conn.close()


@pytest.mark.parametrize('point', ['copy', 'publish'])
def test_failure_preserves_copies(tmp_path, monkeypatch, point):
    source = tmp_path / 'live.db'
    with sqlite3.connect(source) as conn:
        conn.execute('CREATE TABLE items (id INTEGER)')
    url = f'sqlite:///{source}'
    directory = tmp_path / 'backups'
    scheduled_backup.run_backup(url, directory)
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    def fail(*args, **kwargs):
        raise OSError('secret')
    if point == 'copy':
        monkeypatch.setattr(backup, '_connect_source', fail)
    else:
        monkeypatch.setattr(backup.os, 'link', fail)
    with pytest.raises(backup.BackupError):
        scheduled_backup.run_backup(url, directory)
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before


def test_settings(tmp_path, monkeypatch):
    monkeypatch.delenv('WGOCTOPUS_DATA_DIR', raising=False)
    monkeypatch.delenv('WGOCTOPUS_BACKUP_DIR', raising=False)
    monkeypatch.delenv('WGOCTOPUS_BACKUP_INTERVAL_SECONDS', raising=False)
    url = f'sqlite:///{tmp_path}/live.db'
    assert scheduled_backup.settings(url) == (tmp_path / 'backups', 86400)
    monkeypatch.setenv('WGOCTOPUS_BACKUP_DIR', str(tmp_path / 'elsewhere'))
    monkeypatch.setenv('WGOCTOPUS_BACKUP_INTERVAL_SECONDS', '42')
    assert scheduled_backup.settings(url) == (tmp_path / 'elsewhere', 42)
    monkeypatch.setenv('WGOCTOPUS_BACKUP_INTERVAL_SECONDS', 'nan')
    with pytest.raises(ValueError):
        scheduled_backup.settings(url)


def test_loop_retries_and_redacts(tmp_path, caplog):
    async def exercise():
        stop = asyncio.Event()
        task = asyncio.create_task(scheduled_backup.backup_loop(stop, 'secret', tmp_path, 0.001))
        await asyncio.sleep(0.7)
        stop.set()
        await asyncio.wait_for(task, 4)
    asyncio.run(exercise())
    assert 'worker exited with code' in caplog.text
    assert 'secret' not in caplog.text


def test_shutdown_during_locked_backup_preserves_existing(tmp_path, monkeypatch):
    source = tmp_path / 'live.db'
    url = f'sqlite:///{source}'
    conn = sqlite3.connect(source)
    conn.execute('CREATE TABLE items (id INTEGER)')
    conn.commit()
    directory = tmp_path / 'backups'
    for _ in range(3):
        scheduled_backup.run_backup(url, directory)
    before = {p.name: p.read_bytes() for p in directory.glob('*.db')}
    conn.execute('BEGIN EXCLUSIVE')
    monkeypatch.setattr(scheduled_backup, '_SHUTDOWN_GRACE_SECONDS', 0.1)
    async def exercise():
        stop = asyncio.Event()
        task = asyncio.create_task(scheduled_backup.backup_loop(stop, url, directory, 60))
        await asyncio.sleep(0.5)
        stop.set()
        await asyncio.wait_for(task, 3)
    try:
        asyncio.run(exercise())
    finally:
        conn.rollback()
        conn.close()
    assert {p.name: p.read_bytes() for p in directory.glob('*.db')} == before


def test_periodic_worker_creates_snapshots(tmp_path):
    source = tmp_path / 'live.db'
    sqlite3.connect(source).close()
    directory = tmp_path / 'backups'
    async def exercise():
        stop = asyncio.Event()
        task = asyncio.create_task(scheduled_backup.backup_loop(
            stop, f'sqlite:///{source}', directory, 0.01))
        try:
            for _ in range(100):
                if len(list(directory.glob('*.db'))) >= 2:
                    break
                await asyncio.sleep(0.05)
            else:
                pytest.fail('periodic snapshots did not appear')
        finally:
            stop.set()
            await asyncio.wait_for(task, 4)
    asyncio.run(exercise())


def test_shutdown_escalates_to_kill(monkeypatch):
    class StuckProcess:
        def __init__(self):
            self.actions = []
            self.alive = True
        def is_alive(self):
            return self.alive
        def join(self, timeout):
            assert timeout == 0
        def terminate(self):
            self.actions.append('terminate')
        def kill(self):
            self.actions.append('kill')
            self.alive = False
    process = StuckProcess()
    monkeypatch.setattr(scheduled_backup, '_SHUTDOWN_GRACE_SECONDS', 0)
    monkeypatch.setattr(scheduled_backup, '_TERMINATE_GRACE_SECONDS', 0)
    asyncio.run(scheduled_backup._stop_worker(process))
    assert process.actions == ['terminate', 'kill']
    assert not process.is_alive()


def test_directory_sync_failure_preserves_existing(tmp_path, monkeypatch):
    source = tmp_path / "live.db"
    sqlite3.connect(source).close()
    directory = tmp_path / "backups"
    url = f"sqlite:///{source}"
    for _ in range(3):
        scheduled_backup.run_backup(url, directory)
    existing = {p.name for p in directory.iterdir()}
    def fail(_path):
        raise OSError("sync failed")
    monkeypatch.setattr(scheduled_backup, "_fsync", fail)
    with pytest.raises(OSError):
        scheduled_backup.run_backup(url, directory)
    assert existing <= {p.name for p in directory.iterdir()}


def test_clock_rollback_keeps_new_snapshot(tmp_path, monkeypatch):
    source = tmp_path / "live.db"
    sqlite3.connect(source).close()
    directory = tmp_path / "backups"
    url = f"sqlite:///{source}"
    for _ in range(3):
        scheduled_backup.run_backup(url, directory)
    class OldClock:
        @classmethod
        def now(cls, tz):
            from datetime import datetime
            return datetime(2000, 1, 1, tzinfo=tz)
    monkeypatch.setattr(scheduled_backup, "datetime", OldClock)
    before = set(directory.glob('*.db'))
    for _ in range(3):
        scheduled_backup.run_backup(url, directory)
    names = set(directory.glob('*.db'))
    assert len(names) == 3
    assert not (before & names)
    assert all(p.name > max(before).name for p in names)


def test_repeated_sync_failure_then_success(tmp_path, monkeypatch):
    source = tmp_path / 'live.db'
    sqlite3.connect(source).close()
    directory = tmp_path / 'backups'
    url = f'sqlite:///{source}'
    for _ in range(3):
        scheduled_backup.run_backup(url, directory)
    before = {p.name: p.read_bytes() for p in directory.glob('*.db')}
    sync = scheduled_backup._fsync

    def fail_parent(path):
        if path == tmp_path:
            raise OSError('secret')
        sync(path)

    monkeypatch.setattr(scheduled_backup, '_fsync', fail_parent)
    for _ in range(4):
        with pytest.raises(OSError):
            scheduled_backup.run_backup(url, directory)
        assert {p.name: p.read_bytes() for p in directory.glob('*.db')} == before
    monkeypatch.setattr(scheduled_backup, '_fsync', sync)
    scheduled_backup.run_backup(url, directory)
    assert len(set(before) & {p.name for p in directory.glob('*.db')}) == 2


def test_interrupted_worker_cleans_temp_on_next_run(tmp_path):
    import subprocess
    import sys
    import time
    source = tmp_path / 'live.db'
    conn = sqlite3.connect(source)
    conn.execute('CREATE TABLE items (id INTEGER)')
    conn.commit()
    conn.execute('BEGIN EXCLUSIVE')
    directory = tmp_path / 'backups'
    url = f'sqlite:///{source}'
    code = 'from pathlib import Path; from wgoctopus_orch.scheduled_backup import run_backup; import sys; run_backup(sys.argv[1], Path(sys.argv[2]))'
    proc = subprocess.Popen([sys.executable, '-c', code, url, str(directory)])
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            temps = list(directory.glob('*.tmp')) if directory.exists() else []
            if temps:
                break
            assert proc.poll() is None
            time.sleep(0.02)
        else:
            pytest.fail('worker did not create its temporary snapshot')
        proc.kill()
        proc.wait(timeout=5)
        assert temps[0].exists()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        conn.rollback()
        conn.close()
    unrelated = directory / '.unrelated.tmp'
    unrelated.write_text('keep')
    scheduled_backup.run_backup(url, directory)
    assert not temps[0].exists()
    assert unrelated.read_text() == 'keep'


def test_malformed_snapshot_name_is_ignored(tmp_path):
    source = tmp_path / 'live.db'
    sqlite3.connect(source).close()
    directory = tmp_path / 'backups'
    directory.mkdir()
    malformed = directory / ('wgoctopus-99999999T999999999999Z-' + 'a' * 32 + '.db')
    malformed.write_text('unrelated')
    scheduled_backup.run_backup(f'sqlite:///{source}', directory)
    assert malformed.read_text() == 'unrelated'


def test_nested_parents_synced_before_snapshot_even_on_retry(tmp_path, monkeypatch):
    source = tmp_path / 'live.db'
    sqlite3.connect(source).close()
    directory = tmp_path / 'a' / 'b' / 'backups'
    url = f'sqlite:///{source}'
    synced = []
    sync = scheduled_backup._fsync
    create = scheduled_backup.create_backup
    parents = {tmp_path, directory.parent, directory.parent.parent}

    def record(path):
        assert directory.is_dir()
        if path == tmp_path and fail:
            raise OSError('ancestor sync')
        sync(path)
        synced.append(path)

    def snapshot(*args):
        assert parents <= set(synced)
        return create(*args)

    monkeypatch.setattr(scheduled_backup, '_fsync', record)
    monkeypatch.setattr(scheduled_backup, 'create_backup', snapshot)
    fail = True
    with pytest.raises(OSError, match='ancestor sync'):
        scheduled_backup.run_backup(url, directory)
    assert not list(directory.glob('*.db'))
    synced.clear()
    fail = False
    assert scheduled_backup.run_backup(url, directory)


@pytest.fixture
def populated(tmp_path):
    source = tmp_path / 'live.db'
    sqlite3.connect(source).close()
    directory = tmp_path / 'backups'
    url = f'sqlite:///{source}'
    for _ in range(3):
        assert scheduled_backup.run_backup(url, directory)
    return url, directory, sorted(directory.glob('*.db'))


def test_publication_order(populated, monkeypatch):
    url, directory, old = populated
    sync, link, unlink = scheduled_backup._fsync, scheduled_backup.os.link, Path.unlink
    events = []

    def record_sync(path):
        sync(path)
        if path == directory:
            events.append('sync')

    def record_link(src, dst):
        link(src, dst)
        if dst.suffix in ('.ready', '.db'):
            events.append(dst.suffix)

    def record_unlink(path, **kwargs):
        unlink(path, **kwargs)
        if path.suffix == '.ready' or path in old:
            events.append('remove ' + path.suffix)

    monkeypatch.setattr(scheduled_backup, '_fsync', record_sync)
    monkeypatch.setattr(scheduled_backup.os, 'link', record_link)
    monkeypatch.setattr(Path, 'unlink', record_unlink)
    assert scheduled_backup.run_backup(url, directory)
    assert events == ['.ready', 'sync', '.db', 'sync', 'remove .ready', 'sync', 'remove .db', 'sync']


@pytest.mark.parametrize('point', ['before_decision', 'before_final', 'after_final'])
def test_interrupted_publication(populated, monkeypatch, point):
    url, directory, old = populated
    link = scheduled_backup.os.link

    def interrupt(src, dst):
        if dst.suffix == '.ready' and point == 'before_decision':
            raise SystemExit(99)
        if dst.suffix == '.db':
            if point == 'after_final':
                link(src, dst)
            raise SystemExit(99)
        link(src, dst)

    with monkeypatch.context() as patch:
        patch.setattr(scheduled_backup.os, 'link', interrupt)
        with pytest.raises(SystemExit):
            scheduled_backup.run_backup(url, directory)
    private, = [p for p in directory.iterdir() if p.suffix in ('.pending', '.ready')]
    final = directory / private.stem[1:]
    inode = private.stat().st_ino
    assert final.exists() == (point == 'after_final')
    assert all(p.exists() for p in old)
    unlink = Path.unlink

    def guard(path, **kwargs):
        assert path != final
        unlink(path, **kwargs)

    monkeypatch.setattr(Path, 'unlink', guard)
    assert scheduled_backup.run_backup(url, directory)
    assert not private.exists()
    if point == 'before_decision':
        assert not final.exists()
    else:
        assert final.stat().st_ino == inode
    assert len(list(directory.glob('*.db'))) == 3


def test_final_sync_failure_and_repeated_recovery(populated, monkeypatch):
    url, directory, old = populated
    sync = scheduled_backup._fsync

    def fail(path):
        if path == directory and len(list(directory.glob('*.db'))) == 4:
            raise OSError('final sync')
        sync(path)

    with monkeypatch.context() as patch:
        patch.setattr(scheduled_backup, '_fsync', fail)
        assert scheduled_backup.run_backup(url, directory) is False
        ready, = directory.glob('*.ready')
        final = directory / ready.stem[1:]
        for _ in range(2):
            with pytest.raises(OSError, match='final sync'):
                scheduled_backup.run_backup(url, directory)
            assert final.samefile(ready) and all(p.exists() for p in old)
    final.unlink()  # Simulate loss of the unsynced directory entry.
    inode = ready.stat().st_ino
    assert scheduled_backup.run_backup(url, directory)
    assert not ready.exists() and final.stat().st_ino == inode
    assert sorted(directory.glob('*.db'))[:2] == [old[-1], final]


def test_recovery_refuses_conflict(populated):
    url, directory, old = populated
    ready = directory / f'.{old[-1].name}.ready'
    ready.write_bytes(b'other inode')
    with pytest.raises(OSError, match='conflicting'):
        scheduled_backup.run_backup(url, directory)
    assert ready.read_bytes() == b'other inode'
    assert sorted(directory.glob('*.db')) == old
    assert not ready.samefile(old[-1])


@pytest.mark.parametrize('survives', [False, True])
def test_uncertain_decision_never_prunes_before_recovery(tmp_path, monkeypatch, survives):
    source = tmp_path / 'live.db'
    sqlite3.connect(source).close()
    url = f'sqlite:///{source}'
    directory = tmp_path / 'backups'
    for _ in range(3):
        assert scheduled_backup.run_backup(url, directory)
    original = sorted(directory.glob('*.db'))
    sync = scheduled_backup._fsync

    def fail_decision(path):
        if path == directory and list(directory.glob('*.ready')):
            raise OSError('decision sync')
        sync(path)

    with monkeypatch.context() as patch:
        patch.setattr(scheduled_backup, '_fsync', fail_decision)
        assert scheduled_backup.run_backup(url, directory) is False
        for _ in range(2):
            with pytest.raises(OSError, match='decision sync'):
                scheduled_backup.run_backup(url, directory)
        assert all(p.exists() for p in original)
    assert sorted(directory.glob('*.db')) == original
    ready, = directory.glob('*.ready')
    candidate = directory / ready.stem[1:]
    if not survives:
        next(directory.glob('*.ready')).unlink()  # Crash loses unsynced link.
    assert scheduled_backup.run_backup(url, directory)
    expected = original + ([candidate] if survives else [])
    assert sorted(directory.glob('*.db'))[:2] == expected[-2:]
    assert len(list(directory.glob('*.db'))) == 3
