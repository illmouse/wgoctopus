"""Offline roll-forward restore on trusted local storage with flock, fsync and atomic rename.

Stop all clients and inhibit restart across crashes until restore or recovery succeeds.
The ownership lock excludes cooperative owners only; arbitrary SQLite clients ignore it.
Never open a pending database, even read-only. Do not fork.
Pre-intent crashes may leave private orphan copies but cannot change the live set.
"""

import ctypes
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path

from . import ownership
from .backup import SIDECAR_SUFFIXES
from .recovery_validation import validate_snapshot

STEPS = ("-wal", "-shm", "publish", "activate", "done")


class RestoreError(RuntimeError):
    """Unsafe restore state; keep maintenance in effect."""


def _require(condition, message="inconsistent restore state"):
    if not condition:
        raise RestoreError(message)


def _exists(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _regular(path):
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unsafe file")
    return info


def _identity(path):
    info = _regular(path)
    with path.open("rb") as stream:
        return [info.st_dev, info.st_ino, hashlib.file_digest(stream, "sha256").hexdigest()]


def _sync(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _copy(source, target):
    before = _identity(source)
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o400)
    with os.fdopen(fd, "wb") as dst, source.open("rb") as src:
        shutil.copyfileobj(src, dst)
        dst.flush()
        os.fsync(dst.fileno())
    copy = _identity(target)
    _require(before == _identity(source) and before[2] == copy[2], "copy mismatch")
    return before, copy


def _adj(db, suffix):
    return db.with_name(db.name + suffix)


def _reserve_missing(db):
    # Hold the same ownership inode across first publication without creating SQLite.
    with ownership._fork_lock:
        return ownership._acquire_sidecar(db, None, _adj(db, '.ownership.lock'))


def _publish_missing(stage, db):
    # Linux renameat2: fail closed rather than clobber a late arrival.
    rename = getattr(ctypes.CDLL(None, use_errno=True), 'renameat2', None)
    _require(rename is not None, 'atomic no-replace rename unavailable')
    at_fdcwd, rename_noreplace = -100, 1
    if rename(at_fdcwd, os.fsencode(stage), at_fdcwd, os.fsencode(db), rename_noreplace):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), db)


def _single(path):
    _regular(path)
    _no_sidecars(path)


def _no_sidecars(path):
    _require(not any(_exists(_adj(path, s)) for s in SIDECAR_SUFFIXES), "unexpected sidecar")


@contextmanager
def _maintenance(database, maintenance, *, releasing=False):
    _require(maintenance is True, "offline maintenance must be confirmed")
    db = Path(database).absolute()
    db = db.parent.resolve(strict=True) / db.name
    if _exists(db):
        _regular(db)
    url = f'sqlite:///{db}'
    with (
        ownership.maintenance_lock(url, exclusive=True) as barrier,
        (ownership.acquire(url) if _exists(db) else _reserve_missing(db)) as owner,
    ):
        lock = _adj(db, ".ownership.lock")

        def verify():
            _require(
                barrier.sidecar == _adj(db, '.maintenance.lock')
                and barrier._fd is not None
                and os.path.samestat(_regular(barrier.sidecar), os.fstat(barrier._fd))
                and owner.sidecar == lock
                and owner._fd is not None
                and os.path.samestat(_regular(lock), os.fstat(owner._fd)),
                "lost maintenance ownership",
            )

        verify()
        if not releasing:
            _require(not _exists(ownership.release_guard(db)), 'pending quarantine release')
        yield db, _adj(db, ".restore.json"), verify


def _arm_guard(guard):
    # Retry must also sync a guard left by an interrupted creation.
    if _exists(guard):
        _require(_regular(guard).st_size == 0, 'invalid release guard')
        flags = os.O_RDONLY
    else:
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    fd = os.open(guard, flags | os.O_NOFOLLOW, 0o600)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    _sync(guard.parent)


def release_quarantine(database):
    # Only an explicit operator request may begin or resume release.
    with _maintenance(database, True, releasing=True) as (db, journal, verify):
        _require(not _exists(journal), 'pending restore; recover first')
        marker = ownership.quarantine_path(db)
        guard = ownership.release_guard(db)
        marked = _exists(marker)
        _require(_exists(db) and (marked or _exists(guard)), 'quarantine unavailable')
        _regular(db)
        if marked:
            _regular(marker)
        _arm_guard(guard)
        verify()
        if marked:
            marker.unlink()
        # Even guard-only retries must establish durable marker absence.
        _sync(db.parent)
        verify()
        _require(not _exists(marker), 'quarantine changed')
        guard.unlink()  # Commit: authorized removal is already durable.
        try:
            _sync(db.parent)
        except OSError:
            # Re-fence a live failure without reporting success.
            _arm_guard(guard)
            raise


def _encode(record):
    body = json.dumps(record, sort_keys=True).encode()
    return hashlib.sha256(body).hexdigest().encode() + body


def _write(journal, record):
    _atomic_write(journal, _encode(record))


def _atomic_write(journal, data):
    with tempfile.NamedTemporaryFile(dir=journal.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, journal)
    _sync(journal.parent)


def _read(journal, db):
    _require(_regular(journal).st_size < 65536)
    raw = journal.read_bytes()
    try:
        r = json.loads(raw[64:])
        _require(_encode(r) == raw and set(r) == {"db", "id", "old", "new", "step", "version"})
        _require(r['db'] == str(db) and re.fullmatch('[a-f0-9]{32}', r['id']))
        old = r['old']
        _require(type(r['version']) is int and isinstance(old, dict))
        if r['version'] == 1:
            _require('' in old and set(old) <= {'', '-wal', '-shm'})
        else:
            _require(r['version'] == 2 and not old and r['step'] in STEPS[2:])
        for dev, ino, digest in [*old.values(), r["new"]]:
            _require(type(dev) is int and type(ino) is int and re.fullmatch("[a-f0-9]{64}", digest))
        _require(r["step"] in STEPS)
        return r
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RestoreError("invalid restore journal") from exc


def restore(
    database: Path, snapshot: Path, master_key: bytes, *, expected_revision: str, maintenance: bool,
    reject_quarantine: bool = False,
) -> Path | None:
    """Install a static single-file backup. Return the preserved path or None for first install."""
    with _maintenance(database, maintenance) as (db, journal, verify):
        _require(not _exists(journal), "pending restore; recover first")
        if reject_quarantine:
            _require(not _exists(ownership.quarantine_path(db)), 'database already quarantined')
        present = _exists(db)
        if not present:
            _no_sidecars(db)
        source = Path(snapshot)
        _require(source.resolve() != ownership.quarantine_path(db))
        _single(source)
        _require(source.resolve() not in {db, *(_adj(db, s) for s in SIDECAR_SUFFIXES)})
        _require(not _exists(_adj(db, "-journal")), "rollback journal present")
        token = uuid.uuid4().hex
        stage = _adj(db, ".stage." + token)
        _, new = _copy(source, stage)
        try:
            _single(source)
            validate_snapshot(stage, master_key, expected_revision=expected_revision)
            _require(_identity(stage) == new)
        except BaseException:
            stage.unlink()
            raise
        verify()
        old = {}
        if present:
            folder = _adj(db, '.bak.' + token)
            folder.mkdir(mode=0o700)
            for suffix in ('', '-wal', '-shm'):
                live = _adj(db, suffix)
                if not suffix or _exists(live):
                    old[suffix], _ = _copy(live, folder / ('database' + suffix))
            _sync(folder)
        _sync(db.parent)
        verify()
        if not present:
            _require(not _exists(db))
            _no_sidecars(db)
        _require(not _exists(journal))
        _write(journal, {
            'version': 1 if present else 2, 'db': str(db), 'id': token,
            'old': old, 'new': new, 'step': '-wal' if present else 'publish',
        })
        return _resume(db, journal, verify, master_key, expected_revision)


def recover(
    database: Path, master_key: bytes, *, expected_revision: str, maintenance: bool
) -> Path | None:
    """Complete a pending restore without its source. None means no backup (first install or no intent)."""
    with _maintenance(database, maintenance) as (db, journal, verify):
        if not _exists(journal):
            _sync(db.parent)
            return None
        return _resume(db, journal, verify, master_key, expected_revision)


def _resume(db, journal, verify, key, revision):
    r = _read(journal, db)
    folder = _adj(db, ".bak." + r["id"])
    stage = _adj(db, ".stage." + r["id"])
    old = r["old"]
    if old:
        _require(stat.S_ISDIR(folder.lstat().st_mode))
        _require(set(folder.iterdir()) == {folder / ("database" + s) for s in old})
        for suffix, identity in old.items():
            _require(_identity(folder / ("database" + suffix))[2] == identity[2])
    else:
        _require(not _exists(folder))
        _no_sidecars(db)
        _require(_exists(stage) != _exists(db))

    # Only the journaled operation may have taken effect without an acknowledgement.
    start = STEPS.index(r["step"])
    staged = _exists(stage)
    _require(start == 2 or staged == (start < 2))
    candidate = stage if staged else db
    _require(_identity(candidate) == r["new"])
    if staged and old:
        _require(_exists(db) and _identity(db) == old[""])
    _require(not _exists(_adj(db, "-journal")))
    for i, suffix in enumerate(STEPS[:2]):
        path = _adj(db, suffix)
        if _exists(path):
            _require(i >= start and suffix in old and _identity(path) == old[suffix])
        else:
            _require(i <= start or suffix not in old)
    validate_snapshot(candidate, key, expected_revision=revision)
    _sync(db.parent)  # persist a visible but possibly unsynced journal rename
    # Re-arm on every replay, including after publication or an older journal.
    # Persist the marker before even detaching the WAL.
    verify()
    marker = ownership.quarantine_path(db)
    if _exists(marker):
        _regular(marker)
    expected = _encode({'version': 1, 'restore_id': r['id'], 'snapshot_sha256': r['new'][2]})
    _atomic_write(marker, expected)
    for i in range(start, len(STEPS)):
        step = STEPS[i]
        verify()
        _require(_read(journal, db) == r)
        _require(_regular(marker).st_size == len(expected) and marker.read_bytes() == expected,
                 'restore quarantine changed')
        if step in ("-wal", "-shm"):
            path = _adj(db, step)
            if _exists(path):
                _require(step in old and _identity(path) == old[step])
                path.unlink()
        elif step == "publish":
            if not old and staged:
                _single(stage)
                _require(_identity(stage) == r['new'] and not _exists(db))
                _no_sidecars(db)
                verify()
                _publish_missing(stage, db)
            elif staged:
                _single(db)
                _single(stage)
                _require(_identity(stage) == r["new"] and _identity(db) == old[""])
                os.replace(stage, db)
            else:
                _single(db)
                _require(_identity(db) == r['new'])
        else:
            _single(db)
            _require(_identity(db) == r["new"])
            if step == "activate":
                with db.open("rb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    os.fsync(stream.fileno())
            else:
                journal.unlink()
                _sync(db.parent)
                return folder / "database" if old else None
        _sync(db.parent)
        r["step"] = STEPS[i + 1]
        _write(journal, r)
