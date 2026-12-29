import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet

from wgoctopus_orch import db, keystore, ownership, startup_recovery


def old_database(path, revision):
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / 'alembic.ini'))
    config.set_main_option('script_location', str(root / 'migrations'))
    config.set_main_option('sqlalchemy.url', f'sqlite:///{path}')
    config.attributes['wgoctopus_explicit_url'] = True
    command.upgrade(config, revision)


def key_file(path, key):
    path.write_bytes(key + b'\n')
    path.chmod(0o600)


def envelope_database(tmp_path):
    path = tmp_path / 'live.db'
    old_database(path, '0022_crypto_keys')
    key = Fernet.generate_key()
    dek = Fernet.generate_key()
    with sqlite3.connect(path) as conn:
        conn.execute('INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                     (1, keystore._wrap(key, dek), Fernet(dek).encrypt(keystore.CANARY_PLAIN.encode()).decode(),
                      keystore.fingerprint(key), 1, '2020-01-01'))
    key_file(tmp_path / 'master.key', key)
    return path, key


def environment(tmp_path, key):
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'),
               WGOCTOPUS_DATABASE_URL=f'sqlite:///{tmp_path / "live.db"}',
               WGOCTOPUS_DATA_DIR=str(tmp_path), WGOCTOPUS_MASTER_KEY=key.decode(),
               WGOCTOPUS_RECONCILER_ENABLED='false')
    return env


@pytest.mark.parametrize('entry', ['module', 'factory'])
def test_old_envelope_wrong_key_preserves_live_files(tmp_path, entry):
    path, _ = envelope_database(tmp_path)
    with closing(sqlite3.connect(path)) as holder:
        holder.execute('PRAGMA journal_mode=WAL')
        holder.execute('PRAGMA wal_autocheckpoint=0')
        holder.execute('CREATE TABLE wal_sentinel (value TEXT)')
        holder.execute("INSERT INTO wal_sentinel VALUES ('sentinel')")
        holder.commit()
        # Readers can update the transient SHM index, but not durable inputs.
        durable = [path, Path(str(path) + '-wal'), tmp_path / 'master.key']
        before = {p: p.read_bytes() for p in durable}
        expected_keys = holder.execute('SELECT * FROM crypto_keys').fetchall()
        wrong_key = Fernet.generate_key()
        args = ([sys.executable, '-m', 'wgoctopus_orch'] if entry == 'module' else
                [sys.executable, '-m', 'uvicorn', 'wgoctopus_orch.api:create_app', '--factory', '--port', '0'])
        result = subprocess.run(args, cwd=tmp_path, env=environment(tmp_path, wrong_key),
                                capture_output=True, text=True, timeout=30)
        output = result.stdout + result.stderr
        assert result.returncode != 0
        assert 'Master key could not be loaded or verified' in output
        if wrong_key.decode() in output or before[tmp_path / 'master.key'].strip().decode() in output:
            pytest.fail('Startup output disclosed a master key', pytrace=False)
        assert {p: p.read_bytes() for p in durable} == before

        def assert_state(conn):
            assert conn.execute('SELECT value FROM wal_sentinel').fetchall() == [('sentinel',)]
            assert conn.execute('SELECT version_num FROM alembic_version').fetchall() == [('0022_crypto_keys',)]
            assert conn.execute('SELECT * FROM crypto_keys').fetchall() == expected_keys
            assert conn.execute('PRAGMA integrity_check').fetchall() == [('ok',)]

        assert_state(holder)
        with closing(sqlite3.connect(path)) as reopened:
            assert_state(reopened)
        # Cooperative locks are released; they do not fence arbitrary SQLite clients.
        url = f'sqlite:///{path}'
        with ownership.maintenance_lock(url, exclusive=True), ownership.acquire(url):
            assert_state(holder)


def test_old_envelope_valid_key_upgrades(tmp_path, monkeypatch):
    path, key = envelope_database(tmp_path)
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', key.decode())
    url = f'sqlite:///{path}'
    startup_recovery.verify_before_migration(url)
    with sqlite3.connect(path) as conn:
        assert conn.execute('SELECT version_num FROM alembic_version').fetchone()[0] == '0022_crypto_keys'
    db.upgrade_to_head(url)
    with sqlite3.connect(path) as conn:
        assert conn.execute('SELECT version_num FROM alembic_version').fetchone()[0] == db.migration_head()
    engine = db.make_engine(url)
    try:
        keystore.verify_crypto(db.make_session_factory(engine), tmp_path)
    finally:
        engine.dispose()


def test_pending_rotation_verified_without_promotion(tmp_path, monkeypatch):
    path, key = envelope_database(tmp_path)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    pending = tmp_path / 'master.key.new'
    key_file(pending, key)
    key_file(tmp_path / 'master.key', Fernet.generate_key())
    before = {p: p.read_bytes() for p in (path, pending, tmp_path / 'master.key')}
    startup_recovery.verify_before_migration(f'sqlite:///{path}')
    assert {p: p.read_bytes() for p in before} == before


@pytest.mark.parametrize('valid', [False, True])
def test_legacy_old_schema_key_preflight(tmp_path, monkeypatch, valid):
    path = tmp_path / 'live.db'
    old_database(path, '0021_agent_images')
    key = Fernet.generate_key()
    with sqlite3.connect(path) as conn:
        conn.execute('INSERT INTO instances (name, listen_port, address, private_key_enc, public_key, obfuscation, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
                     ('wg0', 1234, '10.0.0.1', Fernet(key).encrypt(b'secret').decode(), 'public', '{}', '2020-01-01'))
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', (key if valid else Fernet.generate_key()).decode())
    before = path.read_bytes()
    if valid:
        startup_recovery.verify_before_migration(f'sqlite:///{path}')
    else:
        with pytest.raises(startup_recovery.KeyVerificationFailure):
            startup_recovery.verify_before_migration(f'sqlite:///{path}')
    assert path.read_bytes() == before
