"""SQLAlchemy engine/session setup and Alembic upgrades."""

import os
import sqlite3
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from .config import database_url, validate_database_url
from .ownership import OwnershipError, maintenance_lock


class _Connection(sqlite3.Connection):
    # Engine disposal does not close checked-out connections.
    def close(self):
        super().close()
        self.barrier.release()


def make_engine(url: str | None = None, *, readonly=False):
    parsed = make_url(validate_database_url(database_url() if url is None else url))
    path = os.path.abspath(parsed.database)
    url = parsed.set(database=path).render_as_string(hide_password=False)

    def connect():
        barrier = maintenance_lock(url)
        try:
            connection = sqlite3.connect(
                Path(path).as_uri() + '?mode=ro' if readonly else path,
                uri=readonly, factory=_Connection, check_same_thread=False, timeout=30)
        except BaseException:
            barrier.release()
            raise
        connection.barrier = barrier
        try:
            with closing(connection.cursor()) as cursor:
                cursor.execute('PRAGMA foreign_keys=ON')
                if not readonly:
                    cursor.execute('PRAGMA journal_mode=WAL')
                    cursor.execute('PRAGMA synchronous=NORMAL')
                cursor.execute('PRAGMA busy_timeout=30000')
            return connection
        except BaseException:
            connection.close()
            raise

    # Never retain idle SQLite handles across maintenance epochs.
    engine = create_engine(url, creator=connect, poolclass=NullPool)
    engine._maintenance_url = url
    return engine


def consumer_url(factory):
    if type(factory) is sessionmaker and factory.class_.__bases__ == (Session,) and not factory.kw.get('binds'):
        engine = factory.kw.get('bind')
        if getattr(engine, '_maintenance_url', None) and isinstance(engine.pool, NullPool):
            return engine._maintenance_url
    raise OwnershipError('Expected a sessionmaker bound directly to a guarded make_engine engine')


@contextmanager
def consumer_scope(factory):
    # Borrow the engine; do not dispose a caller-owned engine.
    url = consumer_url(factory)
    with maintenance_lock(url) as lease:
        if hasattr(factory, '_consumer_lease'):
            raise OwnershipError('Factory already assigned to a consumer scope')
        factory._consumer_lease = (url, lease)
        try:
            yield factory
        finally:
            del factory._consumer_lease


def require_consumer(factory):
    url = consumer_url(factory)
    bound, lease = getattr(factory, '_consumer_lease', (None, None))
    if bound != url or lease._fd is None:
        raise OwnershipError('Worker requires an active consumer_scope')


def make_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)


def migration_head() -> str:
    from alembic.script import ScriptDirectory

    here = Path(__file__).resolve().parents[2]
    root = Path(os.getenv('WGOCTOPUS_MIGRATIONS_PATH', str(here / 'migrations')))
    head = ScriptDirectory(str(root)).get_current_head()
    if head is None:
        raise RuntimeError('No migration head available')
    return head


def upgrade_to_head(url: str | None = None) -> None:
    url = validate_database_url(database_url() if url is None else url)
    here = Path(__file__).resolve().parents[2]
    root = Path(__import__("os").getenv("WGOCTOPUS_MIGRATIONS_PATH", str(here / "migrations")))
    config = Config(__import__("os").getenv("WGOCTOPUS_ALEMBIC_CONFIG", str(here / "alembic.ini")))
    config.set_main_option("script_location", str(root))
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    config.attributes["wgoctopus_explicit_url"] = True
    with maintenance_lock(url):
        command.upgrade(config, "head")


@contextmanager
def cli_engine(url, *, migrate=True, allow_init=False, owned=False, readonly=False, crypto=None, acquire_ownership=False):
    if readonly and migrate:
        raise ValueError('A read-only engine cannot migrate')
    with maintenance_lock(url), ExitStack() as stack:
        from . import ownership
        from .startup_recovery import initialize_missing, recovery_reason, verify_before_migration

        path = ownership._database_path(url, allow_missing=True)
        if (migrate or acquire_ownership) and not owned:
            if ownership._info(path) is None:
                from .restore_transaction import _reserve_missing
                stack.enter_context(_reserve_missing(path))
            else:
                stack.enter_context(ownership.acquire(url))
        reason = recovery_reason(url)
        auto_init = os.getenv('WGOCTOPUS_AUTO_INIT', '').lower() == 'true'
        if reason and not (reason == 'missing' and (allow_init or auto_init)):
            raise OwnershipError(f'Database {reason}; use recovery before running this command')
        if reason == 'missing':
            if not migrate or owned:
                raise OwnershipError('Cannot initialize a missing database without migration and a reservation')
            failure = initialize_missing(path, crypto=crypto)
            if failure:
                raise OwnershipError(f'Database initialization failed: {failure}')
        else:
            at_head = verify_before_migration(url, crypto=crypto)
            if not at_head:
                if not migrate:
                    raise OwnershipError('Database schema mismatch; migration required')
                upgrade_to_head(url)
        engine = make_engine(url, readonly=True) if readonly else make_engine(url)
        try:
            yield engine
        finally:
            engine.dispose()
