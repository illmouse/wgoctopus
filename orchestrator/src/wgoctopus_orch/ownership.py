"""Cooperative SQLite ownership on one local filesystem with working flock.

Not a cross-host or PostgreSQL guarantee. All owners must use this module.
The database and sidecar must reside in trusted directories whose path components
cannot be changed by untrusted actors, throughout acquisition and ownership.
Never remove or replace the sidecar, or rename, replace or hard-link the database
while ownership is in use. Inode checks detect some changes, not all races.
"""
import errno
import fcntl
import os
import stat
import threading
from pathlib import Path

from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError


class OwnershipError(RuntimeError):
    """Ownership cannot be established safely."""


class OwnershipBusy(OwnershipError):
    """Another owner holds the lock."""


def _database_path(url: str, *, allow_missing=False) -> Path:
    try:
        parsed = make_url(url)
    except (ArgumentError, TypeError, ValueError) as exc:
        raise OwnershipError("Invalid SQLite URL") from exc
    name = parsed.database
    if (parsed.drivername not in ("sqlite", "sqlite+pysqlite") or parsed.query
            or parsed.username is not None or parsed.password is not None
            or parsed.host is not None or parsed.port is not None
            or not name or name == ":memory:" or name.startswith("file:")):
        raise OwnershipError("Only local file-backed SQLite URLs without URI options are supported")
    try:
        raw = Path(os.path.abspath(name))
        if allow_missing and _info(raw) is None:
            return raw.parent.resolve(strict=True) / raw.name
        path = raw.resolve(strict=True)
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OwnershipError("Database must be a regular file without hard links")
        return path
    except OwnershipError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise OwnershipError("Cannot resolve SQLite database path") from exc


_owners = set()
_fork_lock = threading.Lock()


def _after_fork_child():
    for owner in _owners:
        os.close(owner._fd)
        owner._fd = None
    _owners.clear()
    _fork_lock.release()


os.register_at_fork(before=_fork_lock.acquire, after_in_parent=_fork_lock.release,
                    after_in_child=_after_fork_child)


class SQLiteOwnership:
    """Held ownership; release explicitly or use as a context manager."""

    def __init__(self, fd: int, sidecar: Path):
        self._fd = fd
        self.sidecar = sidecar

    def release(self) -> None:
        with _fork_lock:
            if self._fd is not None:
                fd, self._fd = self._fd, None
                _owners.discard(self)
                os.close(fd)

    def __enter__(self):
        if self._fd is None:
            raise OwnershipError("Ownership is no longer held")
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.release()


def acquire(url: str) -> SQLiteOwnership:
    """Acquire nonblocking ownership for a SQLAlchemy SQLite URL.

    The sidecar persists after release. Lock contention raises OwnershipBusy;
    unsupported URLs and filesystem failures raise OwnershipError.
    """
    path = _database_path(url)
    sidecar = path.with_name(path.name + ".ownership.lock")
    try:
        database_info = path.stat()
        if not stat.S_ISREG(database_info.st_mode) or database_info.st_nlink != 1:
            raise OwnershipError("Database must be a regular file without hard links")
    except OSError as exc:
        raise OwnershipError("Cannot stat SQLite database") from exc
    with _fork_lock:
        return _acquire_sidecar(path, database_info, sidecar)


def _info(path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def maintenance_lock(url: str, *, exclusive=False) -> SQLiteOwnership:
    # Lock the canonical name even before the first migration creates the DB.
    from .config import validate_database_url

    path = _database_path(validate_database_url(url), allow_missing=True)
    sidecar = path.with_name(path.name + '.maintenance.lock')
    mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    try:
        with _fork_lock:
            owner = _acquire_sidecar(path, _info(path), sidecar, mode)
        try:
            if exclusive:
                check_init(path)
            else:
                check_journal(path)
            return owner
        except BaseException:
            owner.release()
            raise
    except OSError as exc:
        raise OwnershipError('Cannot verify maintenance paths') from exc


def quarantine_path(path: Path) -> Path:
    return path.with_name(path.name + '.restore.quarantine')


RELEASE_SUFFIX = '.restore.release-pending'


def release_guard(path: Path) -> Path:
    return path.with_name(path.name + RELEASE_SUFFIX)


def quarantined(path: Path) -> bool:
    return _info(quarantine_path(path)) is not None or _info(release_guard(path)) is not None


def init_marker(path: Path) -> Path:
    return path.with_name(path.name + '.fresh-init')


def check_init(path):
    if _info(init_marker(path)) is not None:
        raise OwnershipError('Interrupted fresh initialization; inspect offline before opening SQLite')


def check_journal(path):
    # Shared maintenance and directly opened managers both check under lock.
    # Presence alone blocks startup, even for broken symlinks.
    try:
        check_init(path)
        if _info(path.with_name(path.name + '.restore.json')) is not None:
            raise OwnershipError('Pending restore; recover offline before opening SQLite')
        if quarantined(path):
            raise OwnershipError('Post-restore quarantine; remote state is unverified')
    except OSError as exc:
        raise OwnershipError('Cannot verify restore quarantine') from exc


def _acquire_sidecar(path: Path, database_info, sidecar: Path, mode=fcntl.LOCK_EX) -> SQLiteOwnership:
    try:
        fd = os.open(sidecar, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise OwnershipError("Cannot open ownership sidecar") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OwnershipError("Ownership sidecar must be a regular file without hard links")
        try:
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                raise OwnershipBusy("SQLite database is already owned") from exc
            raise OwnershipError("Cannot lock ownership sidecar") from exc
        try:
            current_sidecar = sidecar.lstat()
            locked_sidecar = os.fstat(fd)
            current_database = _info(path)
        except OSError as exc:
            raise OwnershipError("Cannot verify ownership paths") from exc
        if (not stat.S_ISREG(locked_sidecar.st_mode) or locked_sidecar.st_nlink != 1
                or not stat.S_ISREG(current_sidecar.st_mode) or current_sidecar.st_nlink != 1
                or (locked_sidecar.st_dev, locked_sidecar.st_ino) !=
                   (current_sidecar.st_dev, current_sidecar.st_ino)):
            raise OwnershipError("Ownership sidecar changed during acquisition")
        if database_info is None:
            if current_database is not None:
                raise OwnershipError('Database appeared during acquisition')
        elif (current_database is None or not stat.S_ISREG(current_database.st_mode)
              or current_database.st_nlink != 1 or not os.path.samestat(database_info, current_database)):
            raise OwnershipError('Database changed during acquisition')
        owner = SQLiteOwnership(fd, sidecar)
        _owners.add(owner)
        return owner
    except BaseException:
        os.close(fd)
        raise
