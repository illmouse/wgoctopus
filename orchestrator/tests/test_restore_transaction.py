import sqlite3
from contextlib import closing

import pytest
from test_recovery_validation import snapshot as snapshot  # noqa: PLC0414 - pytest fixture re-export

from wgoctopus_orch import ownership
from wgoctopus_orch import restore_transaction as tx
from wgoctopus_orch.recovery_validation import SnapshotValidationError

OPTIONS = {"maintenance": True, "expected_revision": "head"}


@pytest.fixture
def live(tmp_path):
    # Freeze a quiescent WAL set before last-close checkpoint. No clients on live.
    db = tmp_path / "live"
    with closing(sqlite3.connect(tmp_path / "writer")) as writer:
        assert writer.execute("pragma journal_mode=wal").fetchone() == ("wal",)
        writer.execute("create table old(value)")
        writer.execute("insert into old values(42)")
        writer.commit()
        for suffix in ("", "-wal", "-shm"):
            tx._adj(db, suffix).write_bytes((tmp_path / ("writer" + suffix)).read_bytes())
    return db


def files(db):
    return [tx._adj(db, s).read_bytes() for s in ("", "-wal", "-shm")]


def interrupt(monkeypatch, live, source, key, step, after):
    write = tx._write

    def interrupted(path, record):
        if record["step"] == step:
            if after:
                write(path, record)
            raise InterruptedError
        write(path, record)

    with monkeypatch.context() as patch:
        patch.setattr(tx, "_write", interrupted)
        with pytest.raises(InterruptedError):
            tx.restore(live, source, key, **OPTIONS)


@pytest.mark.parametrize("step", tx.STEPS)
@pytest.mark.parametrize("after", [False, True])
def test_replay(monkeypatch, live, snapshot, step, after):
    source, key = snapshot
    expected = source.read_bytes()
    before = files(live)
    interrupt(monkeypatch, live, source, key, step, after)
    source.unlink()
    bak = tx.recover(live, key, **OPTIONS)
    if step == "-wal" and not after:
        assert bak is None and files(live) == before
        return
    assert ownership.quarantine_path(live).is_file()
    assert files(bak) == before
    assert live.read_bytes() == expected
    assert not list(live.parent.glob("live-*"))
    assert tx.recover(live, key, **OPTIONS) is None
    # Read a disposable writable copy; committed data exists only in WAL.
    check = live.parent / "check"
    for suffix, data in zip(("", "-wal", "-shm"), before, strict=True):
        tx._adj(check, suffix).write_bytes(data)
    with closing(sqlite3.connect(check)) as db:
        assert db.execute("select * from old").fetchall() == [(42,)]


@pytest.mark.parametrize(
    "glob", ["live.stage.*", "live.bak.*/database-wal", "live.restore.json", "live-shm", "live"]
)
def test_corruption_stops_replay(monkeypatch, live, snapshot, glob):
    source, key = snapshot
    interrupt(monkeypatch, live, source, key, "-wal", True)
    with pytest.raises(tx.RestoreError):
        tx.restore(live, source, key, **OPTIONS)
    (path,) = live.parent.glob(glob)
    path.chmod(0o600)
    path.write_bytes(b"changed")
    before = files(live)
    with pytest.raises(tx.RestoreError):
        tx.recover(live, key, **OPTIONS)
    assert files(live) == before and tx._adj(live, ".restore.json").exists()


def test_maintenance_and_validation(live, snapshot):
    source, key = snapshot
    before = files(live)
    with pytest.raises(tx.RestoreError):
        tx.restore(live, source, key, maintenance=False, expected_revision="head")
    with ownership.acquire(f"sqlite:///{live}"):
        with pytest.raises(ownership.OwnershipBusy):
            tx.restore(live, source, key, **OPTIONS)
        with pytest.raises(ownership.OwnershipBusy):
            tx.recover(live, key, **OPTIONS)
    with pytest.raises(SnapshotValidationError):
        tx.restore(live, source, key, maintenance=True, expected_revision="wrong")
    assert files(live) == before


def test_preserve_previous(live, snapshot):
    source, key = snapshot
    before = files(live)
    first = tx.restore(live, source, key, **OPTIONS)
    second = tx.restore(live, source, key, **OPTIONS)
    assert first != second and files(first) == before
    assert second.read_bytes() == source.read_bytes()


def test_quarantine_survives_process_restart(live, snapshot):
    import subprocess
    import sys
    from pathlib import Path

    source, key = snapshot
    tx.restore(live, source, key, **OPTIONS)
    marker = ownership.quarantine_path(live)
    original = marker.read_bytes()
    assert key not in original and marker.stat().st_mode & 0o777 == 0o600
    assert not tx._adj(live, '.restore.json').exists()
    probe = '''
import asyncio
from wgoctopus_orch import api, ownership

def forbidden(*args):
    raise AssertionError('entered migration or operation recovery')

api.upgrade_to_head = api.open_manager = forbidden
async def start():
    app = api.create_app(migrate=True)
    try:
        async with app.router.lifespan_context(app):
            raise AssertionError('started')
    except ownership.OwnershipError as exc:
        if 'Post-restore quarantine' not in str(exc):
            raise
asyncio.run(start())
'''
    for _ in range(2):
        subprocess.run(
            [sys.executable, '-c', probe], check=True, timeout=30, cwd=live.parent,
            env={'PYTHONPATH': str(Path(tx.__file__).resolve().parents[1]),
                 'WGOCTOPUS_DATABASE_URL': f'sqlite:///{live}',
                 'WGOCTOPUS_API_ALLOW_NO_AUTH': 'true', 'WGOCTOPUS_DATA_DIR': str(live.parent)},
        )
        assert marker.read_bytes() == original and live.read_bytes() == source.read_bytes()


def test_marker_directory_sync_failure_prevents_publication(live, snapshot, monkeypatch):
    source, key = snapshot
    before = files(live)
    marker = ownership.quarantine_path(live)
    sync = tx._sync

    def fail(directory):
        if directory == live.parent and marker.exists():
            raise OSError('marker sync failed')
        sync(directory)

    with monkeypatch.context() as patch:
        patch.setattr(tx, '_sync', fail)
        with pytest.raises(OSError, match='marker sync failed'):
            tx.restore(live, source, key, **OPTIONS)
    assert files(live) == before
    with pytest.raises(ownership.OwnershipError, match='Pending restore'):
        ownership.maintenance_lock(f'sqlite:///{live}')
    marker.unlink()  # model lost rename following failed fsync
    tx.recover(live, key, **OPTIONS)
    with pytest.raises(ownership.OwnershipError, match='Post-restore quarantine'):
        ownership.maintenance_lock(f'sqlite:///{live}')


@pytest.mark.asyncio
@pytest.mark.parametrize('kind', ['empty', 'symlink', 'error'])
async def test_invalid_quarantine_blocks_manager_and_barrier(live, monkeypatch, kind):
    from wgoctopus_orch import db, operation_lifecycle

    marker = ownership.quarantine_path(live)
    if kind == 'empty':
        marker.touch()
    elif kind == 'symlink':
        marker.symlink_to('absent')
    else:
        info = ownership._info

        def denied(path):
            if path == marker:
                raise PermissionError
            return info(path)

        monkeypatch.setattr(ownership, '_info', denied)
    url = f'sqlite:///{live}'
    with pytest.raises(ownership.OwnershipError, match='quarantine'):
        ownership.maintenance_lock(url)
    engine = db.make_engine(url)
    try:
        with pytest.raises(ownership.OwnershipError, match='quarantine'):
            await operation_lifecycle.open_manager(db.make_session_factory(engine))
    finally:
        engine.dispose()
    with ownership.acquire(url), ownership.maintenance_lock(url, exclusive=True):
        pass


@pytest.mark.parametrize('step', ['publish', 'activate', 'done'])
@pytest.mark.parametrize('after', [False, True])
def test_first_install_replay(tmp_path, snapshot, monkeypatch, step, after):
    source, key = snapshot
    db = tmp_path / 'missing'
    expected = source.read_bytes()
    interrupt(monkeypatch, db, source, key, step, after)
    source.unlink()
    journal = tx._adj(db, '.restore.json')
    if step == 'publish' and not after:
        assert tx.recover(db, key, **OPTIONS) is None
        assert not db.exists() and not ownership.quarantine_path(db).exists()
        return
    assert db.exists() == (step != 'publish')
    record = tx._read(journal, db)
    assert record['version'] == 2 and record['old'] == {}
    with pytest.raises(ownership.OwnershipError, match='Pending restore'):
        ownership.maintenance_lock(f'sqlite:///{db}')
    with pytest.raises(SnapshotValidationError):
        tx.recover(db, key, maintenance=True, expected_revision='wrong')
    assert journal.exists()
    ownership.quarantine_path(db).unlink(missing_ok=True)
    assert tx.recover(db, key, **OPTIONS) is None
    assert db.read_bytes() == expected and db.stat().st_mode & 0o777 == 0o600
    assert not journal.exists() and not list(tmp_path.glob('missing.bak.*'))
    assert tx.recover(db, key, **OPTIONS) is None
    with pytest.raises(ownership.OwnershipError, match='Post-restore quarantine'):
        ownership.maintenance_lock(f'sqlite:///{db}')


@pytest.mark.parametrize('suffix', tx.SIDECAR_SUFFIXES)
def test_first_install_orphans(tmp_path, snapshot, monkeypatch, suffix):
    source, key = snapshot
    db = tmp_path / 'missing'
    orphan = tx._adj(db, suffix)
    orphan.write_bytes(b'old')
    with pytest.raises(tx.RestoreError):
        tx.restore(db, source, key, **OPTIONS)
    assert orphan.read_bytes() == b'old' and not db.exists()
    orphan.unlink()
    interrupt(monkeypatch, db, source, key, 'publish', True)
    orphan.symlink_to('absent')
    with pytest.raises(tx.RestoreError):
        tx.recover(db, key, **OPTIONS)
    assert orphan.is_symlink() and not db.exists()


def test_first_install_no_clobber(tmp_path, snapshot, monkeypatch):
    source, key = snapshot
    db = tmp_path / 'missing'
    publish = tx._publish_missing

    def race(stage, target):
        assert ownership.quarantine_path(target).exists()
        target.write_bytes(b'other')
        publish(stage, target)

    monkeypatch.setattr(tx, '_publish_missing', race)
    with pytest.raises(FileExistsError):
        tx.restore(db, source, key, **OPTIONS)
    with pytest.raises(tx.RestoreError):
        tx.recover(db, key, **OPTIONS)
    assert db.read_bytes() == b'other' and tx._adj(db, '.restore.json').exists()


def test_first_install_lock(tmp_path, snapshot, monkeypatch):
    source, key = snapshot
    db = tmp_path / 'missing'
    url = f'sqlite:///{db}'
    with ownership.maintenance_lock(url) as lock:
        inode = lock.sidecar.stat().st_ino
        with pytest.raises(ownership.OwnershipBusy):
            tx.restore(db, source, key, **OPTIONS)
        with pytest.raises(ownership.OwnershipBusy):
            tx.recover(db, key, **OPTIONS)
    with pytest.raises(SnapshotValidationError):
        tx.restore(db, source, key, maintenance=True, expected_revision='wrong')
    assert not db.exists() and not tx._adj(db, '.restore.json').exists()
    publish = tx._publish_missing

    def probe(stage, target):
        assert not target.exists()
        with pytest.raises(ownership.OwnershipBusy):
            ownership.maintenance_lock(url)
        publish(stage, target)
        with pytest.raises(ownership.OwnershipBusy):
            ownership.maintenance_lock(url)
        with pytest.raises(ownership.OwnershipBusy):
            ownership.acquire(url)

    monkeypatch.setattr(tx, '_publish_missing', probe)
    assert tx.restore(db, source, key, **OPTIONS) is None
    assert lock.sidecar.stat().st_ino == inode and db.read_bytes() == source.read_bytes()


@pytest.mark.parametrize('published', [False, True])
def test_first_install_directory_sync_failure(tmp_path, snapshot, monkeypatch, published):
    source, key = snapshot
    db = tmp_path / 'missing'
    marker = ownership.quarantine_path(db)
    sync = tx._sync

    def fail(directory):
        if marker.exists() and db.exists() == published:
            raise OSError('directory sync failed')
        sync(directory)

    with monkeypatch.context() as patch:
        patch.setattr(tx, '_sync', fail)
        with pytest.raises(OSError, match='directory sync failed'):
            tx.restore(db, source, key, **OPTIONS)
    assert db.exists() == published
    journal = tx._adj(db, '.restore.json')
    assert tx._read(journal, db)['step'] == 'publish'
    tx.recover(db, key, **OPTIONS)
    assert db.read_bytes() == source.read_bytes() and marker.exists() and not journal.exists()
