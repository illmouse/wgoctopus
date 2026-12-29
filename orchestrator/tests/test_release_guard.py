import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from wgoctopus_orch import ownership, recovery_api, startup_recovery
from wgoctopus_orch import restore_transaction as tx

ROUTE = '/quarantine/release'
ACK = {'X-Confirm-Quarantine-Release': recovery_api.RELEASE_ACK}
AUTH = {'Authorization': 'Bearer current'}


@pytest.mark.parametrize('failure', [1, 2, 3, 4])
def test_release_sync_failure(tmp_path, monkeypatch, failure):
    db = tmp_path / 'db'
    db.touch()
    marker = ownership.quarantine_path(db)
    marker.touch()
    guard = ownership.release_guard(db)
    events = []
    app = recovery_api.create_recovery_app(
        token='current', expires_at=time.monotonic() + 60, backup_dir=tmp_path,
        master_key=None, expected_revision='head', database=db, quarantined=True,
        restart=lambda: events.append('restart'))
    calls = []
    sync = os.fsync

    def inject(fd):
        calls.append((stat.S_ISDIR(os.fstat(fd).st_mode), marker.exists(), guard.exists()))
        if len(calls) == failure:
            raise OSError('injected sync failure')
        sync(fd)

    with TestClient(app) as client:
        monkeypatch.setattr(os, 'fsync', inject)
        assert client.post(ROUTE, headers=AUTH | ACK).status_code == 503
        assert not events and guard.exists() and marker.exists() == (failure < 3)
        with pytest.raises(ownership.OwnershipError, match='quarantine'):
            ownership.maintenance_lock(f'sqlite:///{db}')
        assert client.post(ROUTE, headers=AUTH).status_code == 428
        assert client.post(ROUTE, headers=ACK).status_code == 401
        assert client.post(ROUTE, headers=AUTH | ACK).status_code == 200
        assert events == ['restart'] and not ownership.quarantined(db)
        assert client.post(ROUTE, headers=AUTH | ACK).status_code == 401
    order = [(False, True, True), (True, True, True), (True, False, True), (True, False, False)]
    assert calls[:failure] == order[:failure]
    assert calls[-2:] == order[-2:]


@pytest.mark.parametrize('boundary', [1, 2, 3, 4])
def test_process_crash_and_restart(tmp_path, monkeypatch, boundary):
    import uvicorn

    db = tmp_path / 'db'
    db.touch()
    ownership.quarantine_path(db).touch()
    child = '''
import os, sys
from wgoctopus_orch import restore_transaction as tx
sync = os.fsync
count = 0
def crash(fd):
    global count
    count += 1
    if count == int(sys.argv[2]):
        os._exit(73)
    sync(fd)
os.fsync = crash
tx.release_quarantine(sys.argv[1])
'''
    env = dict(os.environ, PYTHONPATH=str(Path(tx.__file__).resolve().parents[1]))
    result = subprocess.run([sys.executable, '-c', child, str(db), str(boundary)], env=env, timeout=20, check=False)
    assert result.returncode == 73
    assert ownership.quarantine_path(db).exists() == (boundary < 3)
    if boundary == 4:  # Marker removal synced before guard unlink.
        assert not ownership.quarantined(db)
        return
    guard = ownership.release_guard(db)
    assert guard.exists()
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{db}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setattr(recovery_api.secrets, 'token_urlsafe', lambda size: 'current')
    restarts = []
    monkeypatch.setattr(os, 'execv', lambda *args: restarts.append(args))

    def serve(server):
        with TestClient(server.config.app) as client:
            status = client.get('/status', headers=AUTH).json()
            assert status['quarantined'] and not status['restore_available']
            assert not status['fresh_init_available']
            stale = {'Authorization': 'Bearer previous'}
            assert client.post(ROUTE, headers=stale | ACK).status_code == 401
            assert client.post(ROUTE, headers=AUTH).status_code == 428
            assert guard.exists() and not server.should_exit
            assert client.post(ROUTE, headers=AUTH | ACK).status_code == 200
            assert server.should_exit and not ownership.quarantined(db)

    monkeypatch.setattr(uvicorn.Server, 'run', serve)
    assert startup_recovery.select_recovery()
    assert len(restarts) == 1
