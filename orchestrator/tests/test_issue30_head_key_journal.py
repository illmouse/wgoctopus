import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from wgoctopus_orch import db, keystore, startup_recovery


@pytest.mark.parametrize('entry', ['module', 'cli'])
def test_wrong_key_head_preserves_delete_database(tmp_path, entry):
    path = tmp_path / 'live.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    key, dek = Fernet.generate_key(), Fernet.generate_key()
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute('PRAGMA journal_mode=DELETE').fetchone() == ('delete',)
        conn.execute('INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                     (1, keystore._wrap(key, dek), Fernet(dek).encrypt(keystore.CANARY_PLAIN.encode()).decode(),
                      keystore.fingerprint(key), 1, '2020-01-01'))
        conn.commit()
    before = path.read_bytes()
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'),
               WGOCTOPUS_DATABASE_URL=url, WGOCTOPUS_DATA_DIR=str(tmp_path),
               WGOCTOPUS_MASTER_KEY=Fernet.generate_key().decode(),
               WGOCTOPUS_AUTO_MIGRATE='false')
    args = [sys.executable, '-m', 'wgoctopus_orch']
    if entry == 'cli':
        args += ['rotate-master-key', '--generate']
    result = subprocess.run(args, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert result.returncode != 0
    assert 'Master key could not be loaded or verified' in result.stdout + result.stderr
    assert path.read_bytes() == before
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute('PRAGMA journal_mode').fetchone() == ('delete',)
    assert not Path(str(path) + '-wal').exists()
    assert not Path(str(path) + '-journal').exists()


def test_cli_head_valid_key_needs_no_temporary_directory(tmp_path, monkeypatch):
    path = tmp_path / 'live.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    key, dek = Fernet.generate_key(), Fernet.generate_key()
    with closing(sqlite3.connect(path)) as conn:
        conn.execute('INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                     (1, keystore._wrap(key, dek), Fernet(dek).encrypt(keystore.CANARY_PLAIN.encode()).decode(),
                      keystore.fingerprint(key), 1, '2020-01-01'))
        conn.commit()
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', key.decode())
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))

    def unavailable(*args, **kwargs):
        raise OSError('temporary directory unavailable')

    monkeypatch.setattr(startup_recovery.tempfile, 'TemporaryDirectory', unavailable)
    with db.cli_engine(url) as engine:
        with engine.connect() as conn:
            assert conn.exec_driver_sql('SELECT version_num FROM alembic_version').scalar() == db.migration_head()
