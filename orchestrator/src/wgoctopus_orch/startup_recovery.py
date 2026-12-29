"""Select isolated recovery before constructing the normal application."""
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from sqlalchemy.exc import DBAPIError

from . import ownership
from .config import database_url, validate_database_url


def _expected_schema(revision):
    # Replay migrations in memory, never against the database being probed.
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from alembic.script import ScriptDirectory
    from sqlalchemy import create_engine

    root = Path(os.getenv('WGOCTOPUS_MIGRATIONS_PATH', str(Path(__file__).resolve().parents[2] / 'migrations')))
    revisions = list(reversed(list(ScriptDirectory(str(root)).walk_revisions())))
    if revision not in {item.revision for item in revisions}:
        return None
    engine = create_engine('sqlite://')
    try:
        with engine.begin() as conn:
            with Operations.context(MigrationContext.configure(conn)):
                for item in revisions:
                    item.module.upgrade()
                    if item.revision == revision:
                        break
            names = conn.exec_driver_sql("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").scalars().all()
            return {name: {row[1] for row in conn.exec_driver_sql(
                'PRAGMA table_info(' + chr(34) + name.replace(chr(34), chr(34) * 2) + chr(34) + ')'
            )} for name in names}
    finally:
        engine.dispose()


def recovery_reason(url: str) -> str | None:
    url = validate_database_url(url)
    with ownership.maintenance_lock(url):
        path = ownership._database_path(url, allow_missing=True)
        if ownership._info(path) is None:
            return 'missing'
        try:
            with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
                result = db.execute('PRAGMA quick_check').fetchall()
                if result != [('ok',)]:
                    return 'corrupt'
                tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if 'alembic_version' not in tables:
                    return 'uninitialized'
                columns = {row[1] for row in db.execute('PRAGMA table_info(alembic_version)')}
                if 'version_num' not in columns:
                    return 'uninitialized'
                versions = db.execute('SELECT version_num FROM alembic_version').fetchall()
                if not versions or any(not isinstance(row[0], str) or not row[0].strip() for row in versions):
                    return 'uninitialized'
                if len(versions) != 1:
                    return 'schema mismatch'
                expected = _expected_schema(versions[0][0])
                if expected is None or not expected.keys() <= tables:
                    return 'schema mismatch'
                for table, required in expected.items():
                    quoted = chr(34) + table.replace(chr(34), chr(34) * 2) + chr(34)
                    actual = {row[1] for row in db.execute(f'PRAGMA table_info({quoted})')}
                    if not required <= actual:
                        return 'schema mismatch'
        except sqlite3.DatabaseError as exc:
            return _database_failure(exc)
    return None


def select_recovery(*, prepare=False) -> bool:
    url = database_url()
    path = ownership._database_path(url, allow_missing=True)
    if (ownership._info(ownership.release_guard(path)) is None
            and ownership._info(path.with_name(path.name + '.restore.json')) is not None):
        from .db import migration_head
        from .keystore import data_dir_for, find_kek
        from .restore_transaction import recover

        key = find_kek(data_dir_for(url))
        if key is None:
            raise ownership.OwnershipError('Pending restore requires the effective master key')
        recover(path, key[0], expected_revision=migration_head(), maintenance=True)
    if ownership.quarantined(path):
        reason = 'quarantined'
    elif prepare:
        reason = _prepare(url, path)
    else:
        reason = recovery_reason(url)
    if reason is None or (not prepare and reason == 'missing' and os.getenv('WGOCTOPUS_AUTO_INIT', '').lower() == 'true'):
        return False
    from .db import migration_head
    from .keystore import data_dir_for, find_kek
    from .recovery_api import run

    data_dir = data_dir_for(url)
    key = find_kek(data_dir)
    backup_dir = Path(os.getenv('WGOCTOPUS_RECOVERY_BACKUP_DIR') or os.getenv('WGOCTOPUS_BACKUP_DIR') or str(data_dir / 'backups'))
    revision = migration_head()
    port = int(os.getenv('WGOCTOPUS_RECOVERY_PORT', '18080'))
    ttl = int(os.getenv('WGOCTOPUS_RECOVERY_TTL', '900'))
    host = os.getenv('WGOCTOPUS_RECOVERY_HOST', '127.0.0.1')
    if not host.strip():
        raise ValueError('Invalid recovery host')
    if not 1 <= port <= 65535 or not 1 <= ttl <= 3600:
        raise ValueError('Invalid recovery port or TTL')
    print(f'Database {reason}; starting isolated recovery API', flush=True)
    run(backup_dir, key[0] if key else None, revision, port, ttl, reason == 'missing', host)
    return True


def _database_failure(exc, *, migrating=False):
    error = exc.orig if isinstance(exc, DBAPIError) else exc
    if not isinstance(error, sqlite3.DatabaseError):
        raise exc
    code = getattr(error, 'sqlite_errorcode', 0) & 0xff
    if code in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
        return 'corrupt'
    if code in (sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_IOERR):
        return 'open failed'
    if migrating and code in (sqlite3.SQLITE_ERROR, sqlite3.SQLITE_CONSTRAINT,
                              sqlite3.SQLITE_MISMATCH, sqlite3.SQLITE_SCHEMA):
        return 'migration failed'
    raise exc


def _prepare(url, path):
    from . import restore_transaction as tx

    migrate = os.getenv('WGOCTOPUS_AUTO_MIGRATE', 'true').lower() == 'true'
    with ownership.maintenance_lock(url):
        missing = ownership._info(path) is None
        with tx._reserve_missing(path) if missing else ownership.acquire(url):
            reason = recovery_reason(url)
            if reason == 'missing' and migrate and os.getenv('WGOCTOPUS_AUTO_INIT', '').lower() == 'true':
                # Never leave a partial database at the live name on failed first migration.
                tx._no_sidecars(path)
                with tempfile.TemporaryDirectory(dir=path.parent) as folder:
                    stage = Path(folder) / 'database'
                    stage.touch(mode=0o600)
                    failure = _upgrade_and_open(f'sqlite:///{stage}', migrate=True)
                    if failure:
                        return failure
                    tx._single(stage)
                    ownership.check_journal(path)
                    tx._no_sidecars(path)
                    tx._publish_missing(stage, path)
                return None
            return reason or _upgrade_and_open(url, migrate=migrate)


def _upgrade_and_open(url, *, migrate):
    from . import db
    if migrate:
        try:
            db.upgrade_to_head(url)
        except (sqlite3.DatabaseError, DBAPIError) as exc:
            return _database_failure(exc, migrating=True)
    engine = db.make_engine(url)
    try:
        with engine.connect() as conn:
            revision = conn.exec_driver_sql('SELECT version_num FROM alembic_version').scalar()
            if revision != db.migration_head():
                return 'schema mismatch'
    except (sqlite3.DatabaseError, DBAPIError) as exc:
        return _database_failure(exc)
    finally:
        engine.dispose()
    return None
