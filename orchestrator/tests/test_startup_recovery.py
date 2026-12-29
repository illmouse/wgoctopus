import sqlite3

import pytest
from test_recovery_validation import snapshot as snapshot  # noqa: PLC0414

from wgoctopus_orch import ownership, recovery_api, startup_recovery


def url(path):
    return 'sqlite:///' + str(path)


def test_probe_missing_healthy_corrupt_and_quarantine(tmp_path):
    path = tmp_path / 'db'
    assert startup_recovery.recovery_reason(url(path)) == 'missing'
    assert not path.exists()
    from wgoctopus_orch.db import upgrade_to_head
    upgrade_to_head(url(path))
    assert startup_recovery.recovery_reason(url(path)) is None
    path.write_bytes(b'not a database')
    assert startup_recovery.recovery_reason(url(path)) == 'corrupt'
    ownership.quarantine_path(path).touch()
    with pytest.raises(ownership.OwnershipError):
        startup_recovery.recovery_reason(url(path))


def test_missing_defaults_to_recovery_using_effective_key(tmp_path, monkeypatch):
    from cryptography.fernet import Fernet
    from wgoctopus_orch.db import migration_head

    path = tmp_path / 'missing'
    inline, file_key = Fernet.generate_key(), Fernet.generate_key()
    key_file = tmp_path / 'key'
    key_file.write_bytes(file_key)
    key_file.chmod(0o600)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url(path))
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', inline.decode())
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY_FILE', str(key_file))
    monkeypatch.delenv('WGOCTOPUS_AUTO_INIT', raising=False)
    monkeypatch.delenv('WGOCTOPUS_BACKUP_DIR', raising=False)
    monkeypatch.delenv('WGOCTOPUS_RECOVERY_BACKUP_DIR', raising=False)
    calls = []
    monkeypatch.setattr(recovery_api, 'run', lambda *args: calls.append(args))
    assert startup_recovery.select_recovery()
    assert calls == [(tmp_path / 'backups', inline, migration_head(), 18080, 900, True, '127.0.0.1')]
    assert not path.exists()
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    assert not startup_recovery.select_recovery()
    assert not path.exists()


def test_missing_key_starts_recovery(tmp_path, monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url(tmp_path / 'missing'))
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    monkeypatch.delenv('WGOCTOPUS_AUTO_INIT', raising=False)
    calls = []
    monkeypatch.setattr(recovery_api, 'run', lambda *args: calls.append(args))
    assert startup_recovery.select_recovery()
    assert calls[0][1] is None
    assert not (tmp_path / 'master.key').exists()
    assert not (tmp_path / 'missing').exists()


def test_corrupt_database_ignores_auto_init_and_uses_key_file(tmp_path, monkeypatch):
    from cryptography.fernet import Fernet

    path = tmp_path / 'db'
    path.write_bytes(b'not a database')
    key = Fernet.generate_key()
    key_file = tmp_path / 'master.key'
    key_file.write_bytes(key)
    key_file.chmod(0o600)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url(path))
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    calls = []
    monkeypatch.setattr(recovery_api, 'run', lambda *args: calls.append(args))
    assert startup_recovery.select_recovery()
    assert calls[0][1] == key
    assert path.read_bytes() == b'not a database'


def test_direct_app_startup_does_not_create_missing_database(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from wgoctopus_orch.api import create_app

    path = tmp_path / 'missing'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url(path))
    monkeypatch.delenv('WGOCTOPUS_AUTO_INIT', raising=False)
    with pytest.raises(RuntimeError, match='Database missing'):
        with TestClient(create_app()):
            pass
    assert not path.exists()


def test_interrupted_restore_replays_on_process_restart(tmp_path, snapshot):
    import os
    import subprocess
    import sys
    from pathlib import Path

    from wgoctopus_orch.db import migration_head
    from wgoctopus_orch import restore_transaction as tx

    source, key = snapshot
    with sqlite3.connect(source) as db:
        db.execute('UPDATE alembic_version SET version_num = ?', (migration_head(),))
    live = tmp_path / 'live'
    with sqlite3.connect(live) as db:
        db.execute('CREATE TABLE old (id INTEGER)')
    env = dict(os.environ, WGOCTOPUS_DATABASE_URL=url(live),
               WGOCTOPUS_DATA_DIR=str(tmp_path), WGOCTOPUS_MASTER_KEY=key.decode(),
               PYTHONPATH=str(Path(tx.__file__).resolve().parents[1]))
    crash = '''
import os, sys
from pathlib import Path
from wgoctopus_orch import restore_transaction as tx
from wgoctopus_orch.db import migration_head
write = tx._write
def interrupted(path, record):
    write(path, record)
    if record['step'] == 'publish':
        os._exit(73)
tx._write = interrupted
tx.restore(Path(sys.argv[1]), Path(sys.argv[2]), os.environ['WGOCTOPUS_MASTER_KEY'].encode(), expected_revision=migration_head(), maintenance=True)
'''
    result = subprocess.run([sys.executable, '-c', crash, str(live), str(source)], env=env, timeout=60)
    assert result.returncode == 73
    journal = tx._adj(live, '.restore.json')
    assert journal.exists()
    restart = '''
from wgoctopus_orch import recovery_api, startup_recovery
def run(*args):
    print('RECOVERY_MODE', flush=True)
recovery_api.run = run
assert startup_recovery.select_recovery()
'''
    result = subprocess.run([sys.executable, '-c', restart], env=env, timeout=60, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert 'RECOVERY_MODE' in result.stdout
    assert not journal.exists()
    assert ownership.quarantine_path(live).is_file()
    assert live.read_bytes() == source.read_bytes()


@pytest.mark.parametrize('kind', ['zero', 'empty_sqlite'])
def test_uninitialized_database_enters_recovery_without_startup(tmp_path, monkeypatch, kind):
    from fastapi.testclient import TestClient
    from wgoctopus_orch import api

    path = tmp_path / 'db'
    if kind == 'zero':
        path.touch()
    else:
        with sqlite3.connect(path) as db:
            db.execute('PRAGMA user_version=1')
    original = path.read_bytes()
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url(path))
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    monkeypatch.setattr(recovery_api, 'run', lambda *args: None)
    monkeypatch.setattr(api, 'upgrade_to_head', lambda *args: pytest.fail('migration started'))
    monkeypatch.setattr(api, 'open_manager', lambda *args: pytest.fail('worker started'))
    assert startup_recovery.select_recovery()
    with pytest.raises(RuntimeError, match='uninitialized'):
        with TestClient(api.create_app()):
            pass
    assert path.read_bytes() == original


@pytest.mark.parametrize('migrate', [True, False])
def test_cli_engine_does_not_create_missing_database(tmp_path, migrate):
    from wgoctopus_orch.db import cli_engine

    path = tmp_path / 'missing'
    with pytest.raises(ownership.OwnershipError, match='missing'):
        with cli_engine(url(path), migrate=migrate):
            pytest.fail('opened database')
    assert not path.exists()


def test_direct_alembic_refuses_missing_database(tmp_path):
    import os
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    path = tmp_path / 'missing'
    env = dict(os.environ, WGOCTOPUS_DATABASE_URL=url(path), PYTHONPATH=str(root / 'src'))
    env.pop('WGOCTOPUS_AUTO_INIT', None)
    result = subprocess.run([sys.executable, '-m', 'alembic', '-c', str(root / 'alembic.ini'),
                             'upgrade', 'head'], cwd=root, env=env, capture_output=True, text=True)
    assert result.returncode != 0
    assert 'Database missing' in result.stderr
    assert not path.exists()


@pytest.mark.parametrize('schema', [
    'CREATE TABLE example (id INTEGER)',
    'CREATE TABLE alembic_version (version_num VARCHAR(32))',
    'CREATE TABLE alembic_version (wrong TEXT)',
])
def test_incomplete_database_is_not_initialized(tmp_path, schema, monkeypatch):
    from wgoctopus_orch.db import cli_engine

    path = tmp_path / 'incomplete.db'
    with sqlite3.connect(path) as conn:
        conn.execute(schema)
    before = path.read_bytes()
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    assert startup_recovery.recovery_reason(url(path)) == 'uninitialized'
    with pytest.raises(ownership.OwnershipError, match='uninitialized'):
        with cli_engine(url(path)):
            pytest.fail('incomplete database accepted')
    assert path.read_bytes() == before


def test_empty_version_in_complete_schema_is_uninitialized(tmp_path):
    from wgoctopus_orch.db import upgrade_to_head

    path = tmp_path / 'db'
    upgrade_to_head(url(path))
    with sqlite3.connect(path) as conn:
        conn.execute('DELETE FROM alembic_version')
    assert startup_recovery.recovery_reason(url(path)) == 'uninitialized'


@pytest.mark.parametrize('damage', [
    'DROP TABLE crypto_keys',
    'ALTER TABLE nodes DROP COLUMN ssh_host',
    "UPDATE alembic_version SET version_num = 'unknown_revision'",
])
def test_schema_mismatch_stops_before_startup(tmp_path, monkeypatch, damage):
    from fastapi.testclient import TestClient
    from wgoctopus_orch import api
    from wgoctopus_orch.db import upgrade_to_head

    path = tmp_path / 'db'
    upgrade_to_head(url(path))
    with sqlite3.connect(path) as conn:
        conn.execute(damage)
    before = path.read_bytes()
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url(path))
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    calls = []
    monkeypatch.setattr(recovery_api, 'run', lambda *args: calls.append(args))
    monkeypatch.setattr(api, 'upgrade_to_head', lambda *args: pytest.fail('migration started'))
    monkeypatch.setattr(api, 'open_manager', lambda *args: pytest.fail('worker started'))
    assert startup_recovery.recovery_reason(url(path)) == 'schema mismatch'
    assert startup_recovery.select_recovery()
    assert calls and not calls[0][5]
    with pytest.raises(RuntimeError, match='schema mismatch'):
        with TestClient(api.create_app()):
            pass
    assert path.read_bytes() == before


@pytest.mark.parametrize('revision', ['0001_initial', '0017_unified_users', '0022_crypto_keys'])
def test_older_revision_is_accepted_and_upgraded(tmp_path, revision):
    from alembic import command
    from alembic.config import Config
    from pathlib import Path
    from wgoctopus_orch.db import upgrade_to_head

    path = tmp_path / 'db'
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / 'alembic.ini'))
    config.set_main_option('script_location', str(root / 'migrations'))
    config.set_main_option('sqlalchemy.url', url(path))
    config.attributes['wgoctopus_explicit_url'] = True
    command.upgrade(config, revision)
    before = path.read_bytes()
    assert startup_recovery.recovery_reason(url(path)) is None
    assert path.read_bytes() == before
    upgrade_to_head(url(path))
    assert startup_recovery.recovery_reason(url(path)) is None


def test_configured_recovery_listener(tmp_path, monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url(tmp_path / 'missing'))
    monkeypatch.delenv('WGOCTOPUS_AUTO_INIT', raising=False)
    monkeypatch.setenv('WGOCTOPUS_RECOVERY_HOST', '0.0.0.0')
    monkeypatch.setenv('WGOCTOPUS_RECOVERY_PORT', '8080')
    calls = []
    monkeypatch.setattr(recovery_api, 'run', lambda *args: calls.append(args))
    assert startup_recovery.select_recovery()
    assert calls[0][3:5] == (8080, 900)
    assert calls[0][6] == '0.0.0.0'
    monkeypatch.setenv('WGOCTOPUS_RECOVERY_HOST', '')
    with pytest.raises(ValueError, match='Invalid recovery host'):
        startup_recovery.select_recovery()
