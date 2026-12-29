import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import inspect

from wgoctopus_orch.config import DatabaseURLInvalid, validate_database_url
from wgoctopus_orch.db import make_engine, upgrade_to_head
from wgoctopus_orch.importer import _database_url


@pytest.mark.parametrize('url', ['sqlite:///relative.db', 'sqlite:////tmp/absolute.db',
                                 'sqlite+pysqlite:///relative.db'])
def test_allowed_urls(url):
    assert validate_database_url(url) == url


@pytest.mark.parametrize('url', ['', 'sqlite://', 'sqlite:///:memory:', 'sqlite:///file:foo',
                                 'sqlite:///foo?mode=memory', 'sqlite:///foo?',
                                 'sqlite+aiosqlite:///foo', 'postgresql://user:secret@host/db',
                                 'sqlite://host/foo', 'not a url'])
def test_rejected_urls_are_safe(url, monkeypatch):
    with pytest.raises(DatabaseURLInvalid) as error:
        validate_database_url(url)
    assert 'secret' not in str(error.value)
    monkeypatch.setattr('wgoctopus_orch.db.create_engine', lambda *a, **k: pytest.fail('engine created'))
    with pytest.raises(DatabaseURLInvalid):
        make_engine(url)
    with pytest.raises(DatabaseURLInvalid):
        upgrade_to_head(url)


def test_explicit_migration_target_overrides_environment(tmp_path, monkeypatch):
    target = tmp_path / 'target.db'
    other = tmp_path / 'other.db'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{other}')
    url = f'sqlite+pysqlite:///{target}'
    upgrade_to_head(url)
    engine = make_engine(url)
    try:
        assert 'alembic_version' in inspect(engine).get_table_names()
    finally:
        engine.dispose()
    assert not other.exists()
    assert _database_url(str(target)) == f'sqlite:///{target}'


def test_api_rejects_before_engine(tmp_path, monkeypatch):
    from wgoctopus_orch.api import create_app

    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', 'postgresql://user:secret@host/db')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr('wgoctopus_orch.db.create_engine', lambda *a, **k: pytest.fail('engine created'))
    monkeypatch.setattr('wgoctopus_orch.api.upgrade_to_head', lambda *a, **k: pytest.fail('migration started'))
    monkeypatch.setattr('wgoctopus_orch.api.load_crypto', lambda *a, **k: pytest.fail('key loaded'))
    with pytest.raises(DatabaseURLInvalid, match='file-backed') as error:
        create_app()
    assert 'secret' not in str(error.value)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('arguments', [
    ['backup', '--out', 'backup.db'], ['export-key', '--out', 'key'],
    ['rotate-keys'], ['reset-token'], ['bootstrap', '--file', 'missing'],
    ['import', 'amnezia', '--source', 'missing', '--name', 'x'],
    ['import-users', '--source', 'missing'],
])
def test_cli_rejects_before_side_effects(tmp_path, arguments):
    root = Path(__file__).resolve().parents[1]
    env = os.environ | {'WGOCTOPUS_DATABASE_URL': 'postgresql://user:secret@host/db',
                        'PYTHONPATH': str(root / 'src')}
    result = subprocess.run([sys.executable, '-m', 'wgoctopus_orch', *arguments],
                            cwd=tmp_path, env=env, text=True, capture_output=True)
    assert result.returncode != 0
    expected = ('invalid database URL' if arguments[0] == 'backup' else
                'DatabaseURLInvalid' if arguments[0].startswith('import') else
                'Database URL must be a file-backed')
    assert expected in result.stderr + result.stdout
    assert 'secret' not in result.stderr + result.stdout
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('offline', [False, True])
def test_direct_alembic_refuses_invalid_url_before_sql(tmp_path, offline):
    root = Path(__file__).resolve().parents[1]
    env = os.environ | {'WGOCTOPUS_DATABASE_URL': 'postgresql://user:secret@host/db',
                        'PYTHONPATH': str(root / 'src')}
    config = tmp_path / 'alembic.ini'
    config.write_text((root / 'alembic.ini').read_text().replace('script_location = migrations',
                      f'script_location = {root / "migrations"}'))
    cmd = [sys.executable, '-m', 'alembic', '-c', str(config), 'upgrade', 'head']
    if offline:
        cmd.append('--sql')
    result = subprocess.run(cmd, cwd=tmp_path, env=env, text=True, capture_output=True)
    assert result.returncode != 0
    assert 'Database URL must be a file-backed' in result.stderr + result.stdout
    assert 'secret' not in result.stderr + result.stdout
    if offline:
        assert not result.stdout.strip()
    assert list(tmp_path.iterdir()) == [config]


@pytest.mark.parametrize('value', [':memory:', 'file:foo', 'sqlite:/foo'])
def test_import_rejects_special_targets(value):
    with pytest.raises(DatabaseURLInvalid):
        _database_url(value)


def test_backup_uses_sqlalchemy_tilde_path(tmp_path, monkeypatch):
    from wgoctopus_orch.backup import create_backup
    import sqlite3

    work, home = tmp_path / 'work', tmp_path / 'home'
    (work / '~').mkdir(parents=True)
    home.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv('HOME', str(home))
    for path, value in [(work / '~' / 'a.db', 'actual'), (home / 'a.db', 'wrong')]:
        with sqlite3.connect(path) as conn:
            conn.execute('CREATE TABLE marker (value TEXT)')
            conn.execute('INSERT INTO marker VALUES (?)', (value,))
    engine = make_engine('sqlite:///~/a.db')
    try:
        with engine.connect() as conn:
            assert conn.exec_driver_sql('SELECT value FROM marker').scalar() == 'actual'
    finally:
        engine.dispose()
    create_backup('sqlite:///~/a.db', work / 'snapshot.db')
    with sqlite3.connect(work / 'snapshot.db') as conn:
        assert conn.execute('SELECT value FROM marker').fetchone()[0] == 'actual'


@pytest.mark.parametrize('env_url', [None, 'sqlite:///chosen.db'])
def test_alembic_ini_percent_never_leaks_and_env_wins(tmp_path, env_url):
    root = Path(__file__).resolve().parents[1]
    ini = (root / 'alembic.ini').read_text()
    ini = ini.replace('script_location = migrations', 'script_location = ' + str(root / 'migrations'))
    ini = ini.replace('sqlalchemy.url = sqlite:///./wgoctopus.db',
                      'sqlalchemy.url = postgresql://user:secret%bad@host/db')
    config = tmp_path / 'alembic.ini'
    config.write_text(ini)
    env = os.environ.copy()
    env.pop('WGOCTOPUS_DATABASE_URL', None)
    env['PYTHONPATH'] = str(root / 'src')
    if env_url is not None:
        env['WGOCTOPUS_DATABASE_URL'] = env_url
        env['WGOCTOPUS_AUTO_INIT'] = 'true'
    result = subprocess.run([sys.executable, '-m', 'alembic', '-c', str(config), 'upgrade', 'head'],
                            cwd=tmp_path, env=env, text=True, capture_output=True)
    assert 'secret' not in result.stdout + result.stderr
    if env_url is None:
        assert result.returncode != 0
        assert 'Database URL must be a file-backed' in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert (tmp_path / 'chosen.db').is_file()


def test_quarantine_destination_reserved_for_backup_and_export(tmp_path, monkeypatch):
    import sqlite3
    from wgoctopus_orch.backup import BackupError, create_backup
    from wgoctopus_orch.__main__ import _key_command

    database = tmp_path / 'live.db'
    with sqlite3.connect(database) as db:
        db.execute('CREATE TABLE example (id INTEGER)')
    url = f'sqlite:///{database}'
    marker = tmp_path / 'live.db.restore.quarantine'
    monkeypatch.setattr('wgoctopus_orch.keystore.export_key', lambda *args: b'secret')
    for present in (False, True):
        if present:
            marker.write_bytes(b'protected')
        with pytest.raises(BackupError):
            create_backup(url, marker, force=True)
        assert _key_command('export-key', ['--db', url, '--out', str(marker), '--force']) == 1
        assert marker.read_bytes() == b'protected' if present else not marker.exists()


def test_symlink_parent_targets_same_database(tmp_path, monkeypatch):
    import sqlite3
    from wgoctopus_orch.backup import BackupError, create_backup, sqlite_path
    from wgoctopus_orch.keystore import data_dir_for
    from wgoctopus_orch.ownership import _database_path

    work = tmp_path / 'work'
    real = tmp_path / 'real'
    (real / 'child').mkdir(parents=True)
    work.mkdir()
    (work / 'link').symlink_to(real / 'child', target_is_directory=True)
    for path, marker in [(real / 'live.db', 'actual'), (work / 'live.db', 'wrong')]:
        with sqlite3.connect(path) as conn:
            conn.execute('CREATE TABLE marker (value TEXT)')
            conn.execute('INSERT INTO marker VALUES (?)', (marker,))
    monkeypatch.chdir(work)
    monkeypatch.delenv('WGOCTOPUS_DATA_DIR', raising=False)
    url = 'sqlite:///link/../live.db'
    engine = make_engine(url)
    try:
        with engine.connect() as conn:
            assert conn.exec_driver_sql('SELECT value FROM marker').scalar() == 'wrong'
    finally:
        engine.dispose()
    assert sqlite_path(url) == work / 'live.db'
    assert _database_path(url) == work / 'live.db'
    assert data_dir_for(url) == work
    create_backup(url, work / 'snapshot.db')
    with sqlite3.connect(work / 'snapshot.db') as conn:
        assert conn.execute('SELECT value FROM marker').fetchone()[0] == 'wrong'
    with pytest.raises(BackupError, match='live database'):
        create_backup(url, work / 'live.db', force=True)
    with sqlite3.connect(work / 'live.db') as conn:
        assert conn.execute('SELECT value FROM marker').fetchone()[0] == 'wrong'


@pytest.mark.parametrize('target,success', [('%(here)s/expected.db', True), (':memory:', False), ('secret%bad', False)])
def test_alembic_ini_interpolation(tmp_path, target, success):
    root = Path(__file__).resolve().parents[1]
    ini = (root / 'alembic.ini').read_text()
    ini = ini.replace('script_location = migrations', 'script_location = ' + str(root / 'migrations'))
    ini = ini.replace('sqlalchemy.url = sqlite:///./wgoctopus.db', 'sqlalchemy.url = sqlite:///' + target)
    config = tmp_path / 'alembic.ini'
    config.write_text(ini)
    env = os.environ.copy()
    env.pop('WGOCTOPUS_DATABASE_URL', None)
    env['PYTHONPATH'] = str(root / 'src')
    env['WGOCTOPUS_AUTO_INIT'] = 'true'
    result = subprocess.run([sys.executable, '-m', 'alembic', '-c', str(config), 'upgrade', 'head'],
                            cwd=tmp_path, env=env, text=True, capture_output=True)
    assert (result.returncode == 0) == success, result.stderr
    assert 'secret' not in result.stdout + result.stderr
    assert (tmp_path / 'expected.db').exists() == success
    assert not (tmp_path / ':memory:').exists()


def test_injected_factory_migration_contract(monkeypatch):
    from wgoctopus_orch.api import create_app
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', 'invalid')
    monkeypatch.setattr('wgoctopus_orch.api.upgrade_to_head', lambda *a, **k: pytest.fail('migration started'))
    factory = lambda: None
    with pytest.raises(ValueError, match='injected'):
        create_app(session_factory=factory, migrate=True)
    assert create_app(session_factory=factory, migrate=False, crypto=object())
    assert create_app(session_factory=factory, crypto=object())


def test_import_sqlite_plus_filename(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert _database_url('sqlite+notes.db') == f'sqlite:///{tmp_path}/sqlite+notes.db'


def test_upgrade_rejects_before_alembic_command(monkeypatch):
    monkeypatch.setattr('wgoctopus_orch.db.command.upgrade', lambda *a, **k: pytest.fail('upgrade called'))
    with pytest.raises(DatabaseURLInvalid):
        upgrade_to_head('')


def test_empty_cli_db_overrides_valid_environment(tmp_path, monkeypatch):
    from wgoctopus_orch.__main__ import _key_command
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{tmp_path}/valid.db')
    monkeypatch.setattr('wgoctopus_orch.db.command.upgrade', lambda *a, **k: pytest.fail('upgrade called'))
    monkeypatch.setattr('wgoctopus_orch.db.create_engine', lambda *a, **k: pytest.fail('engine created'))
    monkeypatch.setattr('wgoctopus_orch.keystore.export_key', lambda *a, **k: pytest.fail('key exported'))
    assert _key_command('export-key', ['--db', '', '--out', str(tmp_path / 'key')]) == 1
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('arguments', [
    ['export-key', '--out', 'key'],
    ['rotate-master-key', '--generate'],
    ['rotate-keys', '--confirm'],
    ['reset-token'],
    ['reset-admin', '--password-file', 'missing'],
    ['bootstrap', '--file', 'missing'],
])
def test_cli_invalid_database_blocks_actual_side_effect_calls(tmp_path, monkeypatch, capsys, arguments):
    from unittest.mock import Mock
    from wgoctopus_orch import __main__ as cli, db, keystore, ownership

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', 'postgresql://user:secret@host/db')
    monkeypatch.setattr(sys, 'argv', ['wgoctopus-orch', *arguments])
    spies = []
    for module, name in [(db, 'make_engine'), (db.command, 'upgrade'),
                         (keystore, 'data_dir_for'), (keystore, 'export_key'),
                         (keystore, 'rotate_master_key'), (keystore, 'crypto_for_url'),
                         (ownership, 'acquire')]:
        spy = Mock(name=name)
        monkeypatch.setattr(module, name, spy)
        spies.append(spy)
    assert cli.main() == 1
    output = capsys.readouterr()
    assert 'Database URL must be a file-backed' in output.err + output.out
    assert 'secret' not in output.err + output.out
    for spy in spies:
        spy.assert_not_called()
    assert not list(tmp_path.iterdir())


@pytest.mark.asyncio
@pytest.mark.parametrize('migrate', [None, False])
async def test_injected_factory_reaches_lifespan_without_migration(monkeypatch, migrate, tmp_path):
    from unittest.mock import AsyncMock, Mock
    from wgoctopus_orch import api

    class StartupReached(Exception):
        pass

    from wgoctopus_orch.db import make_session_factory
    factory = make_session_factory(make_engine(f'sqlite:///{tmp_path}/injected.db'))
    migrate_spy = Mock(name='upgrade_to_head')
    manager_spy = AsyncMock(side_effect=StartupReached)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', 'invalid')
    monkeypatch.setattr(api, 'upgrade_to_head', migrate_spy)
    monkeypatch.setattr(api, 'open_manager', manager_spy)
    app = api.create_app(session_factory=factory, crypto=object(), migrate=migrate)
    with pytest.raises(StartupReached):
        async with app.router.lifespan_context(app):
            pytest.fail('startup should stop at manager')
    manager_spy.assert_awaited_once_with(factory)
    migrate_spy.assert_not_called()


def test_import_colon_filename_is_a_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert _database_url('postgresql:prod') == f'sqlite:///{tmp_path}/postgresql:prod'


@pytest.mark.asyncio
async def test_api_pins_relative_database_before_cwd_change(tmp_path, monkeypatch):
    import sqlite3
    from wgoctopus_orch.api import create_app

    a, b = tmp_path / 'a', tmp_path / 'b'
    a.mkdir()
    b.mkdir()
    (a / 'link').symlink_to(tmp_path, target_is_directory=True)
    target = a / 'data .db'
    # Initialize the database before testing path pinning.
    upgrade_to_head(f'sqlite:///{target}')
    monkeypatch.chdir(a)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', 'sqlite+pysqlite:///link/../data%20.db')
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    monkeypatch.setenv('WGOCTOPUS_API_ALLOW_NO_AUTH', 'true')
    monkeypatch.delenv('WGOCTOPUS_DATA_DIR', raising=False)
    app = create_app()
    monkeypatch.chdir(b)
    async with app.router.lifespan_context(app):
        with app.state.sessions() as session:
            assert session.connection().exec_driver_sql('SELECT version_num FROM alembic_version').scalar()
        assert app.state.operation_manager._owner.sidecar.parent == a
        assert (a / "master.key").is_file()
    assert not (b / 'data .db').exists()
    assert not list(b.iterdir())
