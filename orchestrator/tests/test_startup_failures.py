import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

import httpx
import pytest

from wgoctopus_orch import db, ownership, startup_recovery


@pytest.mark.parametrize('case', ['migration', 'auto-init', 'open'])
def test_service_failure(tmp_path, case):
    root = Path(__file__).resolve().parents[1]
    live = tmp_path / 'live'
    url = f'sqlite:///{live}'
    migrations = tmp_path / 'migrations'
    shutil.copytree(root / 'migrations', migrations, ignore=shutil.ignore_patterns('__pycache__'))
    if case != 'auto-init':
        db.upgrade_to_head(url)
        with closing(sqlite3.connect(live)) as conn:
            if case == 'open':
                conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('CREATE TABLE sentinel (id INTEGER)')
        if case == 'open':
            (tmp_path / 'live-wal').mkdir()
        before = live.read_bytes()
    if case != 'open':
        (migrations / 'versions' / 'fail.py').write_text(f'''
from alembic import op
revision = 'test_failure'
down_revision = {db.migration_head()!r}
def upgrade():
    op.execute('CREATE TABLE partial (id INTEGER)')
    op.execute('INSERT INTO missing_table VALUES (1)')
''')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=str(root / 'src'), WGOCTOPUS_DATABASE_URL=url,
               WGOCTOPUS_DATA_DIR=str(tmp_path), WGOCTOPUS_AUTO_INIT='true',
               WGOCTOPUS_RECOVERY_PORT=str(port), WGOCTOPUS_MIGRATIONS_PATH=str(migrations),
               WGOCTOPUS_API_PORT='0', WGOCTOPUS_RECONCILER_ENABLED='false')
    log = tmp_path / 'output'
    with log.open('w') as stream, subprocess.Popen(
        [sys.executable, '-m', 'wgoctopus_orch'], env=env, cwd=tmp_path,
        stdout=stream, stderr=subprocess.STDOUT,
    ) as process, httpx.Client(base_url=f'http://127.0.0.1:{port}', trust_env=False, timeout=1) as client:
        try:
            if case == 'migration':
                assert process.wait(timeout=30) == 1
                assert 'Database migration failed;' in log.read_text()
                assert live.read_bytes() == before
                assert not (tmp_path / 'master.key').exists()
                return
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                assert process.poll() is None
                lines = log.read_text().splitlines()
                tokens = [line.split()[-1] for line in lines if line.startswith('Recovery bearer token (')]
                if tokens:
                    client.headers['Authorization'] = 'Bearer ' + tokens[0]
                    try:
                        status = client.get('/status')
                        break
                    except httpx.TransportError:
                        pass
                time.sleep(.1)
            else:
                pytest.fail('recovery did not start')
            reason = 'open failed' if case == 'open' else 'migration failed'
            assert f'Database {reason};' in log.read_text()
            assert status.status_code == 200 and not status.json()['fresh_init_available']
            assert client.get('/livez').status_code == 200
            assert client.get('/readyz').status_code == 503
            assert client.get('/healthz').status_code == 404
            assert not (tmp_path / 'master.key').exists()
            with ownership.maintenance_lock(url, exclusive=True):
                if case == 'auto-init':
                    assert not live.exists()
                else:
                    with ownership.acquire(url):
                        assert live.read_bytes() == before
        finally:
            process.terminate()
            process.wait(timeout=10)


def test_startup_owner_and_non_database_errors(tmp_path, monkeypatch):
    live = tmp_path / 'db'
    url = f'sqlite:///{live}'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    monkeypatch.setenv('WGOCTOPUS_AUTO_MIGRATE', 'true')
    assert not startup_recovery.select_recovery(prepare=True)
    with closing(sqlite3.connect(live)) as conn:
        conn.execute("UPDATE alembic_version SET version_num = :revision", {"revision": "0037_operations"})
        conn.commit()
    before = live.read_bytes()

    def fail(_url):
        raise ValueError('bad migration configuration')

    monkeypatch.setattr(db, 'upgrade_to_head', fail)
    with ownership.acquire(url), pytest.raises(ownership.OwnershipBusy):
        startup_recovery.select_recovery(prepare=True)
    with pytest.raises(RuntimeError, match='Database migration failed') as failure:
        startup_recovery.select_recovery(prepare=True)
    assert 'bad migration configuration' not in str(failure.value)
    assert live.read_bytes() == before


@pytest.mark.parametrize('code', [sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_PERM,
                                  sqlite3.SQLITE_READONLY, sqlite3.SQLITE_FULL])
def test_ambiguous_failures_propagate(code):
    exc = sqlite3.OperationalError('private detail')
    exc.sqlite_errorcode = code
    with pytest.raises(sqlite3.OperationalError):
        startup_recovery._database_failure(exc, migrating=True)


def test_recovery_diagnostic_locations_and_key_redaction(tmp_path, monkeypatch, capsys):
    from wgoctopus_orch import recovery_api

    live = tmp_path / 'damaged.db'
    live.write_bytes(b'not a database')
    before = live.read_bytes()
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{live}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')
    monkeypatch.setenv('WGOCTOPUS_BACKUP_DIR', str(tmp_path / 'scheduled'))
    monkeypatch.setenv('WGOCTOPUS_RECOVERY_BACKUP_DIR', str(tmp_path / 'recovery'))
    monkeypatch.setenv('WGOCTOPUS_RECOVERY_HOST', '::1')
    monkeypatch.setenv('WGOCTOPUS_RECOVERY_PORT', '18181')
    monkeypatch.setattr(recovery_api, 'run', lambda *args: None)
    assert startup_recovery.select_recovery()
    output = capsys.readouterr().out
    assert 'Database corrupt;' in output
    assert 'WGOCTOPUS_RECOVERY_HOST' in output
    assert str(tmp_path) not in output
    assert 'AAAAAAAAAAAAAAAA' not in output
    assert live.read_bytes() == before


def test_corruption_error_outside_check_is_not_confirmed():
    exc = sqlite3.DatabaseError('secret')
    exc.sqlite_errorcode = sqlite3.SQLITE_CORRUPT
    assert startup_recovery._database_failure(exc, migrating=True) == 'integrity check inconclusive'


@pytest.mark.parametrize(('host', 'expected'), [
    ('127.0.0.1', 'http://127.0.0.1:18181/'),
    ('::1', 'http://[::1]:18181/'),
    ('0.0.0.0', 'http://127.0.0.1:18181/'),
    ('::', 'http://[::1]:18181/'),
    ('secret.example', 'host withheld'),
])
def test_recovery_listener_diagnostic(host, expected, capsys):
    startup_recovery.diagnostic_locations('sqlite:///live', host, 18181, Path('backups'))
    output = capsys.readouterr().out
    assert expected in output
    if host == 'secret.example':
        assert host not in output
