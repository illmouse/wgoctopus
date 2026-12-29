import asyncio
import sqlite3
import sys
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from wgoctopus_orch import api, db, ownership, startup_recovery


def old_database(path):
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / 'alembic.ini'))
    config.set_main_option('script_location', str(root / 'migrations'))
    config.set_main_option('sqlalchemy.url', f'sqlite:///{path}')
    config.attributes['wgoctopus_explicit_url'] = True
    command.upgrade(config, '0022_crypto_keys')
    with sqlite3.connect(path) as conn:
        revision = conn.execute('SELECT version_num FROM alembic_version').fetchone()[0]
    assert revision == '0022_crypto_keys'
    assert revision != db.migration_head()


@pytest.mark.parametrize('entry', ['module', 'factory'])
@pytest.mark.parametrize('failure', ['copy', 'migration'])
@pytest.mark.parametrize('code', [sqlite3.SQLITE_BUSY, sqlite3.SQLITE_CANTOPEN,
                                  sqlite3.SQLITE_IOERR, sqlite3.SQLITE_ERROR,
                                  sqlite3.SQLITE_CORRUPT])
@pytest.mark.parametrize('wrapped', [False, True])
def test_snapshot_copy_and_migration_entrypoints(tmp_path, monkeypatch, capsys, entry, failure, code, wrapped):
    from wgoctopus_orch import __main__ as cli, recovery_api

    url = f'sqlite:///{tmp_path / "live"}'
    old_database(tmp_path / 'live')
    before = (tmp_path / 'live').read_bytes()
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    secret = 'snapshot-private-secret'
    real_connect = sqlite3.connect
    injected = []

    class Source:
        def __init__(self, connection):
            self.connection = connection

        def __getattr__(self, name):
            return getattr(self.connection, name)

        def backup(self, target):
            injected.append('copy')
            error = sqlite3.OperationalError(secret)
            error.sqlite_errorcode = code
            if wrapped:
                from sqlalchemy.exc import DBAPIError
                raise DBAPIError('private statement', {}, error)
            raise error

        def close(self):
            self.connection.close()

    def connect(database, *args, **kwargs):
        conn = real_connect(database, *args, **kwargs)
        return Source(conn) if isinstance(database, str) and database.endswith('?mode=ro') else conn

    def fail_migration(*args):
        injected.append('migration')
        error = sqlite3.OperationalError(secret)
        error.sqlite_errorcode = code
        if wrapped:
            from sqlalchemy.exc import DBAPIError
            raise DBAPIError('private statement', {}, error)
        raise error

    if failure == 'copy':
        monkeypatch.setattr(startup_recovery.sqlite3, 'connect', connect)
    else:
        monkeypatch.setattr(db, 'upgrade_to_head', fail_migration)
    category = 'Database access error' if failure == 'copy' else 'Database migration failed'
    if entry == 'module':
        monkeypatch.setattr(sys, 'argv', ['wgoctopus_orch'])

        def unexpected_server(*args, **kwargs):
            pytest.fail('Unexpected uvicorn startup')

        monkeypatch.setattr(cli.uvicorn, 'run', unexpected_server)
        calls = []
        monkeypatch.setattr(recovery_api, 'run', lambda *args: calls.append(args))
        recovered = failure == 'copy' and code in (
            sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CORRUPT)
        assert cli.main() == (0 if recovered else 1)
        captured = capsys.readouterr()
        output = captured.out + captured.err
        expected = ('integrity check inconclusive' if code == sqlite3.SQLITE_CORRUPT
                    else 'open failed') if recovered else category
        assert expected in output
        assert len(calls) == int(recovered)
        assert secret not in output
        assert 'private statement' not in output
    else:
        messages = []

        async def receive():
            return {'type': 'lifespan.startup'}

        async def send(message):
            messages.append(message)

        async def run():
            with pytest.raises(RuntimeError) as error:
                await asyncio.wait_for(api.create_app()({'type': 'lifespan'}, receive, send), 5)
            assert category in str(error.value)
            assert secret not in str(error.value)
            assert 'private statement' not in str(error.value)

        asyncio.run(run())
        assert messages == [{'type': 'lifespan.startup.failed',
                             'message': f'{category}; see docs/backup-restore.md'}]
        assert secret not in repr(messages)
        assert 'private statement' not in repr(messages)
    assert injected == [failure]
    assert (tmp_path / 'live').read_bytes() == before


@pytest.mark.asyncio
@pytest.mark.parametrize(('kind', 'category'), [
    ('key', 'Master key could not be loaded or verified'),
    ('migration', 'Database migration failed'),
    ('busy', 'Database ownership is busy'),
    ('ownership', 'Database ownership or recovery state error'),
])
async def test_real_startup_protocol_categories(tmp_path, monkeypatch, kind, category):
    url = f'sqlite:///{tmp_path / "live"}'
    db.upgrade_to_head(url)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    secret = 'private-category-secret'

    def fail(*args, **kwargs):
        errors = {'key': startup_recovery.KeyVerificationFailure, 'migration': RuntimeError,
                  'busy': ownership.OwnershipBusy, 'ownership': ownership.OwnershipError}
        raise errors[kind](secret)

    if kind == 'key':
        monkeypatch.setattr(startup_recovery, 'verify_before_migration', fail)
    elif kind == 'migration':
        monkeypatch.setattr(startup_recovery, 'verify_before_migration', lambda *args: None)
        monkeypatch.setattr(api, 'upgrade_to_head', fail)
    else:
        monkeypatch.setattr(ownership, 'acquire', fail)

    messages = []
    async def receive():
        return {'type': 'lifespan.startup'}
    async def send(message):
        messages.append(message)
    with pytest.raises(RuntimeError) as error:
        await asyncio.wait_for(api.create_app()({'type': 'lifespan'}, receive, send), 5)
    assert messages == [{'type': 'lifespan.startup.failed',
                         'message': f'{category}; see docs/backup-restore.md'}]
    assert category in str(error.value)
    assert secret not in repr(messages) + str(error.value)


@pytest.mark.parametrize('detail, expected', [
    ('Database migration failed; see docs/backup-restore.md', 'Database migration failed'),
    ('Database ownership is busy; see docs/backup-restore.md', 'Database ownership is busy'),
    ('Database ownership or recovery state error; see docs/backup-restore.md', 'Database ownership or recovery state error'),
    ('Master key could not be loaded or verified; see docs/backup-restore.md', 'Master key could not be loaded or verified'),
    ('Database migration failed; see docs/backup-restore.md private-secret', 'Application startup failed'),
    (None, 'Application startup failed'),
])
def test_module_wrapper_allowlist(monkeypatch, detail, expected):
    from wgoctopus_orch import __main__ as cli

    async def app(scope, receive, send):
        await receive()
        await send({'type': 'lifespan.startup.failed', 'message': detail})
        raise RuntimeError('private-secret')

    messages = []
    async def receive():
        return {'type': 'lifespan.startup'}
    async def send(message):
        messages.append(message)
    def run(wrapped, **kwargs):
        with pytest.raises(RuntimeError) as error:
            asyncio.run(asyncio.wait_for(wrapped({'type': 'lifespan'}, receive, send), 5))
        assert expected in str(error.value)
        assert 'private-secret' not in str(error.value)

    monkeypatch.setattr(cli.sys, 'argv', ['wgoctopus_orch'])
    monkeypatch.setattr(startup_recovery, 'select_recovery', lambda **kwargs: False)
    monkeypatch.setattr(api, 'create_app', lambda **kwargs: app)
    monkeypatch.setattr(cli.uvicorn, 'run', run)
    cli.main()
    assert messages == [{'type': 'lifespan.startup.failed', 'message':
                         f'{expected}; stop the API and follow the offline procedure in docs/backup-restore.md'}]
    assert 'private-secret' not in repr(messages)


@pytest.mark.asyncio
@pytest.mark.parametrize('kind', ['sqlite', 'dbapi', 'snapshot_migration'])
async def test_snapshot_failure_protocol_is_classified_and_sanitized(tmp_path, monkeypatch, kind):
    import sqlite3
    from sqlalchemy.exc import DBAPIError

    url = f'sqlite:///{tmp_path / "live"}'
    old_database(tmp_path / 'live')
    before = (tmp_path / 'live').read_bytes()
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    secret = 'snapshot-private-secret'
    injected = []

    def fail(*args, **kwargs):
        injected.append(kind)
        if kind == 'sqlite':
            raise sqlite3.OperationalError(secret)
        raise DBAPIError('private statement', {}, RuntimeError(secret))

    if kind == 'snapshot_migration':
        monkeypatch.setattr(db, 'upgrade_to_head', fail)
    else:
        monkeypatch.setattr(startup_recovery, 'verify_before_migration', fail)

    messages = []
    async def receive():
        return {'type': 'lifespan.startup'}
    async def send(message):
        messages.append(message)

    with pytest.raises(RuntimeError) as error:
        await asyncio.wait_for(api.create_app()({'type': 'lifespan'}, receive, send), 5)
    category = 'Database migration failed' if kind == 'snapshot_migration' else 'Database access error'
    assert messages == [{'type': 'lifespan.startup.failed',
                         'message': f'{category}; see docs/backup-restore.md'}]
    assert category in str(error.value)
    assert secret not in repr(messages) + str(error.value)
    assert injected == [kind]
    assert (tmp_path / 'live').read_bytes() == before
