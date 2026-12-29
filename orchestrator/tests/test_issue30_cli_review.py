"""Isolated characterizations of the issue 30 CLI review concerns."""
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from cryptography.fernet import Fernet

from wgoctopus_orch import db, keystore, ownership


def environment(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'),
               WGOCTOPUS_DATA_DIR=str(tmp_path),
               WGOCTOPUS_DATABASE_URL=f'sqlite:///{tmp_path / "live.db"}')
    return env


def run_cli(tmp_path, *args, env):
    return subprocess.run([sys.executable, '-m', 'wgoctopus_orch', *args], cwd=tmp_path,
                          env=env, capture_output=True, text=True, timeout=30)


def test_rotation_rejects_while_startup_ownership_is_held(tmp_path, monkeypatch):
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    path = tmp_path / 'live.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    engine = db.make_engine(url)
    try:
        keystore.load_crypto(db.make_session_factory(engine), tmp_path)
    finally:
        engine.dispose()
    before = (tmp_path / 'master.key').read_bytes()
    # The same exclusive ownership lease guards the startup preflight.
    with ownership.acquire(url):
        result = run_cli(tmp_path, 'rotate-master-key', '--generate', env=environment(tmp_path))
    assert result.returncode != 0
    assert (tmp_path / 'master.key').read_bytes() == before


def test_wrong_key_cli_preserves_old_database_before_rejection(tmp_path):
    path = tmp_path / 'live.db'
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / 'alembic.ini'))
    config.set_main_option('script_location', str(root / 'migrations'))
    config.set_main_option('sqlalchemy.url', f'sqlite:///{path}')
    config.attributes['wgoctopus_explicit_url'] = True
    command.upgrade(config, '0022_crypto_keys')
    key, dek = Fernet.generate_key(), Fernet.generate_key()
    with sqlite3.connect(path) as conn:
        conn.execute('INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                     (1, keystore._wrap(key, dek), Fernet(dek).encrypt(keystore.CANARY_PLAIN.encode()).decode(),
                      keystore.fingerprint(key), 1, '2020-01-01'))
    env = environment(tmp_path)
    env['WGOCTOPUS_MASTER_KEY'] = Fernet.generate_key().decode()
    result = run_cli(tmp_path, 'rotate-master-key', '--generate', env=env)
    assert result.returncode != 0
    with sqlite3.connect(path) as conn:
        revision = conn.execute('SELECT version_num FROM alembic_version').fetchone()[0]
    assert revision == '0022_crypto_keys'
