"""Consistent online snapshots of the SQLite orchestrator store.

The command copies the live database through SQLite's online backup API, so
committed WAL frames are included without stopping the orchestrator. The master
key is deliberately not touched: it is a separate artefact and must be exported
and stored apart from the database snapshot (see ``docs/backup-restore.md``).
"""

import os
import sqlite3
import tempfile
from pathlib import Path

from sqlalchemy.engine import make_url

from .config import validate_database_url
from .ownership import RELEASE_SUFFIX, OwnershipError, maintenance_lock


class BackupError(RuntimeError):
    """A backup that cannot be taken safely; the message is meant for the operator."""


# SQLite writes these next to a database while it is open or in WAL/rollback mode.
# They belong to one database file and must never be reused for a new snapshot.
SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
_RESERVED = SIDECAR_SUFFIXES + (".maintenance.lock", ".ownership.lock", ".restore.json", ".restore.quarantine", RELEASE_SUFFIX)


def _resolve(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path.absolute()


def _sidecars(database: Path) -> tuple[Path, ...]:
    return tuple(database.with_name(database.name + suffix) for suffix in _RESERVED)


def sqlite_path(url: str) -> Path:
    """Resolve a SQLite database URL to an existing file, never creating the source."""
    try:
        validate_database_url(url)
        parsed = make_url(url)
    except Exception:  # noqa: BLE001 - SQLAlchemy raises ArgumentError for malformed URLs
        raise BackupError("invalid database URL; check --db / WGOCTOPUS_DATABASE_URL") from None
    backend = parsed.get_backend_name()
    if backend != "sqlite":
        raise BackupError(
            f"online backup supports SQLite only; this database is {backend!r}. "
            "Use the database's native backup and keep the master key separately."
        )
    name = parsed.database
    if not name or name == ":memory:":
        raise BackupError("cannot back up an in-memory SQLite database")
    path = Path(os.path.abspath(name))
    path = _resolve(path)
    if not path.is_file():
        raise BackupError(
            f"SQLite database not found at {path}; refusing to create it. "
            "Check --db / WGOCTOPUS_DATABASE_URL."
        )
    return path


def _connect_source(path: Path) -> sqlite3.Connection:
    # mode=rw opens an existing database read/write and never creates a missing one.
    conn = sqlite3.connect(f"{path.as_uri()}?mode=rw", uri=True, timeout=30)
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def _schema_version(conn: sqlite3.Connection) -> str | None:
    try:
        row = conn.execute("SELECT version_num FROM alembic_version LIMIT 1").fetchone()
    except sqlite3.Error:
        return None
    return row[0] if row else None


def _fsync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def create_backup(url: str, out: str | Path, *, force: bool = False) -> dict:
    """Write an online SQLite snapshot to ``out`` and verify its integrity.

    Refuses to overwrite an existing destination unless ``force`` is set; refuses
    the live database, its ``-wal``/``-shm``/``-journal`` sidecars, a symlink
    destination, and a destination that already has SQLite sidecars. The result is
    a single-file database with mode 0600.
    """
    source = sqlite_path(url)
    try:
        with maintenance_lock(url):
            return _create_backup(source, out, force)
    except OwnershipError as exc:
        raise BackupError(str(exc)) from exc


def _create_backup(source, out, force):
    requested = Path(out).expanduser()
    if requested.is_symlink():
        raise BackupError(
            "the destination is a symbolic link; choose a regular file path "
            "(symlinks are not followed, including with --force)"
        )
    destination = _resolve(requested)
    if destination == source:
        raise BackupError("the destination is the live database; choose a different file")
    for sidecar in _sidecars(source):
        if destination == sidecar or destination == _resolve(sidecar):
            raise BackupError(
                f"the destination is a live SQLite sidecar ({sidecar.name}); "
                "choose a different file"
            )
    stale = [path for path in _sidecars(destination) if path.exists() or path.is_symlink()]
    if stale:
        names = ", ".join(path.name for path in stale)
        raise BackupError(
            f"{destination} already has SQLite sidecar files ({names}); "
            "move or remove them before writing a new snapshot"
        )
    if destination.exists():
        if not force:
            raise BackupError(f"{destination} exists; pass --force to overwrite")
        if destination.is_dir():
            raise BackupError(f"{destination} is a directory; choose a file destination")

    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise BackupError(
            f"cannot create the backup directory {destination.parent}: {exc}"
        ) from None

    try:
        fd, temporary_name = tempfile.mkstemp(
            dir=destination.parent, prefix=f".{destination.name}.", suffix=".tmp"
        )
        os.close(fd)
    except OSError as exc:
        raise BackupError(f"cannot create a temporary file next to {destination}: {exc}") from None
    temporary = Path(temporary_name)
    installed = False
    try:
        os.chmod(temporary, 0o600)
        source_conn = _connect_source(source)
        try:
            target_conn = sqlite3.connect(temporary)
            try:
                source_conn.backup(target_conn)  # one consistent snapshot, WAL included
                target_conn.execute("PRAGMA journal_mode=DELETE")  # self-contained single file
                check = target_conn.execute("PRAGMA integrity_check").fetchone()
                if not check or check[0] != "ok":
                    detail = check[0] if check else "no result"
                    raise BackupError(f"backup integrity check failed: {detail}")
                schema_version = _schema_version(target_conn)
            finally:
                target_conn.close()
        finally:
            source_conn.close()

        _fsync(temporary)
        if force:
            os.replace(temporary, destination)
        else:
            try:
                os.link(temporary, destination)  # atomic and never overwrites
            except FileExistsError:
                raise BackupError(
                    f"{destination} appeared while backing up; pass --force to overwrite"
                ) from None
            finally:
                temporary.unlink(missing_ok=True)
        installed = True
        os.chmod(destination, 0o600)
        return {
            "path": str(destination),
            "bytes": destination.stat().st_size,
            "schema_version": schema_version,
            "integrity": "ok",
        }
    except sqlite3.Error as exc:
        raise BackupError(f"SQLite backup failed: {exc}") from None
    except OSError as exc:
        raise BackupError(f"cannot write the backup to {destination}: {exc}") from None
    finally:
        if not installed:
            temporary.unlink(missing_ok=True)
