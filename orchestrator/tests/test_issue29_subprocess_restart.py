"""Exercise recovery and exec restart using only synthetic local data."""
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import httpx
from cryptography.fernet import Fernet
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import backup, db, keystore, ownership, recovery_api
from wgoctopus_orch.crypto import set_default_crypto


def _port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _wait(predicate, process, log, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f'child exited {process.returncode}: {log.read_text()}')
        result = predicate()
        if result:
            return result
        time.sleep(0.1)
    raise AssertionError(f'timed out waiting for service: {log.read_text()}')


def test_restore_release_execs_normal_service(tmp_path):
    key_file = tmp_path / 'master.key'
    keystore.write_key_file(key_file, Fernet.generate_key())
    source = tmp_path / 'source.db'
    url = f'sqlite:///{source}'
    db.upgrade_to_head(url)
    engine = db.make_engine(url)
    try:
        keystore.load_crypto(sessionmaker(bind=engine), tmp_path)
    finally:
        engine.dispose()
        set_default_crypto(None)
    with sqlite3.connect(source) as conn:
        conn.execute("INSERT INTO settings (key, value, encrypted, source, updated_at) VALUES ('subprocess-drill', '29', 0, 'db', CURRENT_TIMESTAMP)")
    backup.create_backup(url, tmp_path / 'snapshot.db')
    target = tmp_path / 'target.db'
    target.write_bytes(b'synthetic corrupt database')
    recovery_port, normal_port = _port(), _port()
    while normal_port == recovery_port:
        normal_port = _port()
    env = {
        'PATH': os.environ.get('PATH', ''), 'HOME': str(tmp_path),
        'PYTHONPATH': str(Path(__file__).resolve().parents[1] / 'src'),
        'WGOCTOPUS_DATABASE_URL': f'sqlite:///{target}',
        'WGOCTOPUS_DATA_DIR': str(tmp_path),
        'WGOCTOPUS_MASTER_KEY_FILE': str(key_file),
        'WGOCTOPUS_RECOVERY_BACKUP_DIR': str(tmp_path),
        'WGOCTOPUS_RECOVERY_HOST': '127.0.0.1',
        'WGOCTOPUS_RECOVERY_PORT': str(recovery_port),
        'WGOCTOPUS_API_HOST': '127.0.0.1',
        'WGOCTOPUS_API_PORT': str(normal_port),
        'WGOCTOPUS_API_TOKEN': 'synthetic-normal-token',
    }
    log = tmp_path / 'child.log'
    with log.open('w') as output:
        process = subprocess.Popen([sys.executable, '-m', 'wgoctopus_orch'], cwd=tmp_path,
                                   env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            def token_at(index):
                tokens = re.findall(r'Recovery bearer token \(expires in \d+s\): (\S+)', log.read_text())
                return tokens[index] if len(tokens) > index else None

            def get(client, path, headers=None):
                try:
                    return client.get(path, headers=headers)
                except httpx.TransportError:
                    return None

            with httpx.Client(base_url=f'http://127.0.0.1:{recovery_port}', trust_env=False, timeout=2) as recovery, \
                    httpx.Client(base_url=f'http://127.0.0.1:{normal_port}', trust_env=False, timeout=2) as normal:
                token = _wait(lambda: token_at(0), process, log)
                _wait(lambda: get(recovery, '/readyz'), process, log)
                assert recovery.get('/readyz').status_code == 503
                auth = {'Authorization': f'Bearer {token}'}
                assert recovery.post('/restore/local/snapshot.db', headers=auth).status_code == 428
                response = recovery.post('/restore/local/snapshot.db', headers=auth | {'X-Restore-Maintenance': recovery_api.ACK})
                assert response.json() == {'installed': True, 'quarantined': True, 'restarting': True}
                fresh = _wait(lambda: token_at(1), process, log)
                assert fresh != token
                new_auth = {'Authorization': f'Bearer {fresh}'}
                _wait(lambda: (r if (r := get(recovery, '/status', new_auth)) is not None and r.status_code == 200 else None), process, log)
                assert recovery.get('/status', headers=new_auth).json()['quarantined'] is True
                assert recovery.get('/readyz').status_code == 503
                assert get(normal, '/readyz') is None
                assert ownership.quarantined(target)
                confirm = {'X-Confirm-Quarantine-Release': recovery_api.RELEASE_ACK}
                assert recovery.post('/quarantine/release', headers=auth | confirm).status_code == 401
                assert recovery.post('/quarantine/release', headers=new_auth).status_code == 428
                assert ownership.quarantined(target)
                assert recovery.post('/quarantine/release', headers=new_auth | confirm).json() == {'quarantined': False, 'restarting': True}
                _wait(lambda: (r if (r := get(normal, '/readyz')) is not None and r.status_code == 200 else None), process, log)
                assert normal.get('/healthz').status_code == 200
                assert not ownership.quarantined(target)
                with sqlite3.connect(target) as conn:
                    assert conn.execute("SELECT value FROM settings WHERE key='subprocess-drill'").fetchone() == (29,)
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
