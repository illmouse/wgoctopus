"""Synthetic end-to-end restore drill; never points at a real installation."""
import sqlite3
import time

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import backup, db, keystore, ownership, recovery_api
from wgoctopus_orch.crypto import set_default_crypto


def test_synthetic_restore_drill(tmp_path, monkeypatch):
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    key = Fernet.generate_key()
    key_file = tmp_path / 'test.key'
    keystore.write_key_file(key_file, key)
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY_FILE', str(key_file))
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    source = tmp_path / 'synthetic-source.db'
    url = f'sqlite:///{source}'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    db.upgrade_to_head(url)
    engine = db.make_engine(url)
    try:
        crypto = keystore.load_crypto(sessionmaker(bind=engine), tmp_path)
        encrypted = crypto.encrypt('synthetic-secret-29')
    finally:
        engine.dispose()
        set_default_crypto(None)
    with sqlite3.connect(source) as conn:
        conn.execute("INSERT INTO settings (key, value, encrypted, source, updated_at) VALUES ('drill', '123', 0, 'db', CURRENT_TIMESTAMP)")
        conn.execute("INSERT INTO ssh_keys (name, public_key, private_key, fingerprint, source, created_at, created_by) VALUES ('drill', 'synthetic-public', ?, 'synthetic-fingerprint', 'imported', CURRENT_TIMESTAMP, 'drill')", (encrypted,))
    snapshot = tmp_path / 'snapshot.db'
    backup.create_backup(url, snapshot)
    source_before, snapshot_before, key_before = source.read_bytes(), snapshot.read_bytes(), key_file.read_bytes()
    target = tmp_path / 'target.db'
    target.write_bytes(b'synthetic corrupt original')
    original = target.read_bytes()
    events = []
    headers = {'Authorization': 'Bearer drill-token', 'X-Restore-Maintenance': recovery_api.ACK}
    def effective():
        return keystore.find_kek(keystore.data_dir_for(url))[0]

    def app(master):
        return recovery_api.create_recovery_app(
            token='drill-token', expires_at=time.monotonic() + 60, backup_dir=tmp_path,
            master_key=master, expected_revision=db.migration_head(), database=target,
            current_key=effective, restart=lambda: events.append('restart'))

    wrong = Fernet.generate_key()
    with TestClient(app(wrong)) as client:
        assert client.post('/validate/local/snapshot.db', headers=headers).status_code == 422
    with TestClient(app(effective())) as client:
        assert client.post('/restore/upload', headers=headers, content=b'corrupt').status_code == 422
        assert target.read_bytes() == original
        assert client.post('/validate/local/snapshot.db', headers=headers).json() == {'valid': True, 'installed': False}
        response = client.post('/restore/local/snapshot.db', headers=headers)
        assert response.json() == {'installed': True, 'quarantined': True, 'restarting': True}
        assert client.get('/status', headers=headers).status_code == 401
    assert events == ['restart']
    assert ownership.quarantine_path(target).is_file()
    assert source.read_bytes() == source_before and snapshot.read_bytes() == snapshot_before
    assert key_file.read_bytes() == key_before
    preserved = list(tmp_path.glob('target.db.bak.*/database'))
    assert len(preserved) == 1 and preserved[0].read_bytes() == original
    with sqlite3.connect(f'{target.as_uri()}?mode=ro', uri=True) as conn:
        assert conn.execute('PRAGMA integrity_check').fetchone() == ('ok',)
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
        assert conn.execute('SELECT version_num FROM alembic_version').fetchone() == (db.migration_head(),)
        assert conn.execute("SELECT value FROM settings WHERE key='drill'").fetchone() == (123,)
        wrapped, canary = conn.execute('SELECT wrapped_dek, canary FROM crypto_keys WHERE is_active = 1').fetchone()
        dek = Fernet(effective()).decrypt(wrapped.encode())
        assert Fernet(dek).decrypt(canary.encode()).decode() == keystore.CANARY_PLAIN
        stored = conn.execute("SELECT private_key FROM ssh_keys WHERE name='drill'").fetchone()[0]
        assert stored == encrypted and Fernet(dek).decrypt(stored.encode()) == b'synthetic-secret-29'
