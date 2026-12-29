import subprocess
import sys
import time

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from wgoctopus_orch import db, fresh_init, keystore, ownership, recovery_api, startup_recovery


@pytest.fixture
def live(tmp_path, monkeypatch):
    path = tmp_path / 'db'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{path}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    return path


@pytest.mark.parametrize('existing', [True, False])
def test_action(live, existing):
    key = Fernet.generate_key() if existing else None
    target = live.parent / 'master.key'
    if existing:
        keystore.write_key_file(target, key)
        before = target.stat()
    restarted = []
    app = recovery_api.create_recovery_app(
        token='secret', expires_at=time.monotonic() + 60, database=live, missing=True,
        backup_dir=live.parent, master_key=key, expected_revision=db.migration_head(),
        restart=lambda: restarted.append(True))
    headers = {'Authorization': 'Bearer secret', 'X-Restore-Maintenance': recovery_api.ACK}
    with TestClient(app) as client:
        assert client.post('/fresh-init').status_code == 401
        assert client.post('/fresh-init', headers=headers).status_code == 428
        assert not live.exists() and target.exists() == existing
        headers['X-Confirm-Fresh-Init'] = 'create-empty-database'
        assert client.post('/fresh-init', headers=headers).status_code == 200
        assert client.post('/fresh-init', headers=headers).status_code == 401
    assert restarted == [True]
    if existing:
        assert before.st_ino == target.stat().st_ino
    assert target.stat().st_mode & 0o777 == 0o600
    fresh_init.validate_snapshot(live, key or keystore.read_key_file(target), expected_revision=db.migration_head())
    assert not startup_recovery.select_recovery()


@pytest.mark.parametrize('suffix', ['', '-wal', '-shm', '-journal', '.restore.json', '.restore.quarantine'])
def test_refuse(live, suffix):
    other = live.with_name(live.name + suffix)
    other.write_bytes(b'preserve')
    with pytest.raises((ownership.OwnershipError, fresh_init.tx.RestoreError)):
        fresh_init.initialize(live, None, db.migration_head())
    assert other.read_bytes() == b'preserve'
    assert not (live.parent / 'master.key').exists()


@pytest.mark.parametrize('point', ['stage', 'master.key', 'db'])
def test_crash(live, point, monkeypatch):
    code = '''
import os, sys
from pathlib import Path
from wgoctopus_orch import fresh_init as init
publish = init.tx._publish_missing
def crash(source, target):
    if sys.argv[2] == 'stage':
        os._exit(71)
    publish(source, target)
    if target.name == sys.argv[2]:
        os._exit(71)
init.tx._publish_missing = crash
init.initialize(Path(sys.argv[1]), None, init.db.migration_head())
'''
    assert subprocess.run([sys.executable, '-c', code, str(live), point], check=False, timeout=60).returncode == 71
    assert live.exists() == (point == 'db')
    assert (live.parent / 'master.key').exists() == (point != 'stage')
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    with pytest.raises(ownership.OwnershipError, match='Interrupted'):
        startup_recovery.select_recovery()
    with pytest.raises(ownership.OwnershipError, match='Interrupted'):
        fresh_init.initialize(live, None, db.migration_head())


@pytest.mark.parametrize('name', ['master.key', 'db'])
def test_no_replace(live, monkeypatch, name):
    other = live.parent / name
    publish = fresh_init.tx._publish_missing

    def race(source, target):
        if target == other:
            other.write_bytes(b'late arrival')
        publish(source, target)

    monkeypatch.setattr(fresh_init.tx, '_publish_missing', race)
    with pytest.raises(FileExistsError):
        fresh_init.initialize(live, None, db.migration_head())
    assert other.read_bytes() == b'late arrival'
    assert ownership.init_marker(live).is_dir()
