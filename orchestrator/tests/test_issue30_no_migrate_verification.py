import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from wgoctopus_orch import api, db, keystore
from test_issue30_snapshot_preflight import envelope_database


def assert_unchanged(path, before):
    assert path.read_bytes() == before
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute('PRAGMA journal_mode').fetchone() == ('delete',)
    assert not Path(str(path) + '-wal').exists()
    assert not Path(str(path) + '-journal').exists()


@pytest.mark.parametrize('key_case', ['correct', 'wrong', 'missing', 'invalid'])
def test_rotate_dry_run_preserves_delete_database(tmp_path, key_case):
    path = tmp_path / 'database #1.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    key, dek = Fernet.generate_key(), Fernet.generate_key()
    with closing(sqlite3.connect(path)) as conn:
        conn.execute('PRAGMA journal_mode=DELETE')
        conn.execute('INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                     (1, keystore._wrap(key, dek), Fernet(dek).encrypt(keystore.CANARY_PLAIN.encode()).decode(), keystore.fingerprint(key), 1, '2020-01-01'))
        conn.commit()
    before = path.read_bytes()
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'), WGOCTOPUS_DATA_DIR=str(tmp_path))
    if key_case != 'missing':
        env['WGOCTOPUS_MASTER_KEY'] = {'correct': key.decode(), 'wrong': Fernet.generate_key().decode(), 'invalid': 'invalid-secret'}[key_case]
    result = subprocess.run([sys.executable, '-m', 'wgoctopus_orch', 'rotate-keys', '--db', url],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    if key_case == 'correct':
        assert result.returncode == 0, result.stderr
        assert 'DRY RUN' in result.stdout
        assert 'node' in result.stdout.lower()
    else:
        assert result.returncode != 0
        assert 'Master key could not be loaded or verified' in result.stderr
        assert 'invalid-secret' not in result.stderr
    assert_unchanged(path, before)
    assert not (tmp_path / 'master.key').exists()


def test_readonly_engine_rejects_writes(tmp_path):
    from sqlalchemy.exc import OperationalError

    path = tmp_path / 'database.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    engine = db.make_engine(url, readonly=True)
    try:
        with engine.connect() as conn:
            with pytest.raises(OperationalError, match='readonly'):
                conn.exec_driver_sql("DELETE FROM alembic_version")
    finally:
        engine.dispose()


def test_rotate_dry_run_wrong_key_preserves_database(tmp_path):
    path = tmp_path / 'live.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    key, dek = Fernet.generate_key(), Fernet.generate_key()
    with closing(sqlite3.connect(path)) as conn:
        conn.execute('PRAGMA journal_mode=DELETE')
        conn.execute('INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                     (1, keystore._wrap(key, dek), Fernet(dek).encrypt(keystore.CANARY_PLAIN.encode()).decode(), keystore.fingerprint(key), 1, '2020-01-01'))
        conn.commit()
    before = path.read_bytes()
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'),
               WGOCTOPUS_MASTER_KEY=Fernet.generate_key().decode(), WGOCTOPUS_DATA_DIR=str(tmp_path))
    result = subprocess.run([sys.executable, '-m', 'wgoctopus_orch', 'rotate-keys', '--db', url],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode != 0
    assert 'Master key could not be loaded or verified' in result.stderr
    assert_unchanged(path, before)


@pytest.mark.asyncio
@pytest.mark.parametrize('wrong_key', [True, False])
async def test_factory_old_schema_never_opens_live_writable(tmp_path, monkeypatch, wrong_key):
    path, key = envelope_database(tmp_path)
    with closing(sqlite3.connect(path)) as conn:
        conn.execute('PRAGMA journal_mode=DELETE')
    before = path.read_bytes()
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{path}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', (Fernet.generate_key() if wrong_key else key).decode())
    app = api.create_app(migrate=False)
    message = 'Master key could not be loaded or verified' if wrong_key else 'schema mismatch'
    with pytest.raises(RuntimeError, match=message):
        async with app.router.lifespan_context(app):
            pytest.fail('startup should fail')
    assert_unchanged(path, before)


def test_cli_without_key_on_empty_head_does_not_initialize_crypto(tmp_path, monkeypatch):
    path = tmp_path / 'live.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    with db.cli_engine(url, migrate=False) as engine:
        with engine.connect() as conn:
            assert conn.exec_driver_sql('SELECT count(*) FROM crypto_keys').scalar() == 0
    assert not (tmp_path / 'master.key').exists()


def test_rotate_dry_run_preserves_wal_and_key(tmp_path):
    path = tmp_path / 'wal.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    key, dek = Fernet.generate_key(), Fernet.generate_key()
    key_path = tmp_path / 'master.key'
    key_path.write_bytes(key)
    wal = Path(str(path) + '-wal')
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute('PRAGMA journal_mode=WAL').fetchone() == ('wal',)
        conn.execute('PRAGMA wal_autocheckpoint=0')
        conn.execute('CREATE TABLE dry_run_sentinel (value TEXT NOT NULL)')
        conn.execute('INSERT INTO dry_run_sentinel VALUES (?)', ('wal sentinel',))
        conn.execute('INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                     (1, keystore._wrap(key, dek), Fernet(dek).encrypt(keystore.CANARY_PLAIN.encode()).decode(), keystore.fingerprint(key), 1, '2020-01-01'))
        conn.commit()
        before_db, before_wal, before_key = path.read_bytes(), wal.read_bytes(), key_path.read_bytes()
        env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
        env.update(PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'), WGOCTOPUS_DATA_DIR=str(tmp_path))
        result = subprocess.run([sys.executable, '-m', 'wgoctopus_orch', 'rotate-keys', '--db', url],
                                cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, result.stderr
        assert 'no database or key changes' in result.stdout
        assert 'lock files and SQLite sidecars' in result.stdout
        assert key.decode() not in result.stdout + result.stderr
        assert path.read_bytes() == before_db
        assert wal.read_bytes() == before_wal
        assert key_path.read_bytes() == before_key
        assert conn.execute('SELECT value FROM dry_run_sentinel').fetchall() == [('wal sentinel',)]
        assert Path(str(path) + '.ownership.lock').is_file()
        assert Path(str(path) + '.maintenance.lock').is_file()
