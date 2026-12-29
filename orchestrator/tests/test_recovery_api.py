from pathlib import Path
import time

import pytest
from fastapi.testclient import TestClient

from wgoctopus_orch import recovery_api

pytest_plugins = ["test_recovery_validation"]


def client(path, key, *, expiry=None):
    app = recovery_api.create_recovery_app(
        token='secret', expires_at=expiry or time.monotonic() + 60,
        backup_dir=path, master_key=key, expected_revision='head')
    return TestClient(app)


def test_auth_isolation_and_validation(snapshot):
    path, key = snapshot
    with client(path.parent, key) as c:
        assert c.get('/livez').json() == {'status': 'ok'}
        assert c.get('/readyz').status_code == 503
        assert c.get('/backups').status_code == 401
        headers = {'Authorization': 'Bearer secret'}
        assert c.get('/healthz', headers=headers).status_code == 404
        assert c.get('/backups', headers=headers).json()['backups'] == [path.name]
        assert c.post('/validate/local/' + path.name, headers=headers).json() == {
            'valid': True, 'installed': False}
        assert c.post('/validate/upload', content=path.read_bytes(), headers=headers).status_code == 200
        assert c.post('/validate/upload', content=b'bad', headers=headers).status_code == 422
    with client(path.parent, key, expiry=time.monotonic() - 1) as c:
        assert c.get('/backups', headers=headers).status_code == 401
        assert c.get('/livez').status_code == 200
        assert c.get('/readyz').status_code == 503


def test_bounds_symlink_and_sidecar(snapshot, monkeypatch):
    path, key = snapshot
    headers = {'Authorization': 'Bearer secret'}
    (path.parent / 'link').symlink_to(path)
    with client(path.parent, key) as c:
        assert c.post('/validate/local/link', headers=headers).status_code == 404
        (path.parent / (path.name + '-wal')).write_bytes(b'wal')
        assert c.post('/validate/local/' + path.name, headers=headers).status_code == 422
        monkeypatch.setattr(recovery_api, 'MAX_BYTES', 4)
        assert c.post('/validate/upload', content=b'12345', headers=headers).status_code == 413
        assert c.post('/validate/local/' + path.name, headers=headers).status_code == 422


def test_restore_endpoints_fail_closed(snapshot, monkeypatch):
    from wgoctopus_orch import restore_transaction

    path, key = snapshot

    def unexpected_restore(*args, **kwargs):
        raise AssertionError('unsafe restore was invoked')

    monkeypatch.setattr(restore_transaction, 'restore', unexpected_restore)
    before = {p.name: p.read_bytes() for p in path.parent.iterdir() if p.is_file()}
    with client(path.parent, key) as c:
        for endpoint in ('/restore/upload', '/restore/local/' + path.name):
            assert c.post(endpoint).status_code == 401
            response = c.post(endpoint, content=path.read_bytes(),
                              headers={'Authorization': 'Bearer secret'})
            assert response.status_code == 503
            assert response.headers['cache-control'] == 'no-store'
    assert {p.name: p.read_bytes() for p in path.parent.iterdir() if p.is_file()} == before


def test_failed_authentication_attempts_are_rate_limited_and_recover(snapshot, monkeypatch):
    path, key = snapshot
    now = [time.monotonic()]
    monkeypatch.setattr(recovery_api.time, 'monotonic', lambda: now[0])
    with client(path.parent, key) as c:
        for _ in range(recovery_api.MAX_AUTH_FAILURES):
            assert c.get('/backups', headers={'Authorization': 'Bearer wrong'}).status_code == 401
        assert c.get('/backups', headers={'Authorization': 'Bearer wrong'}).status_code == 429
        assert c.get('/backups', headers={'Authorization': 'Bearer secret'}).status_code == 200
        now[0] += recovery_api.AUTH_WINDOW_SECONDS
        assert c.get('/backups', headers={'Authorization': 'Bearer wrong'}).status_code == 401


def test_missing_key_status(snapshot):
    path, _ = snapshot
    headers = {'Authorization': 'Bearer secret'}
    with client(path.parent, None) as c:
        assert c.get('/status', headers=headers).json()['master_key_available'] is False
        assert c.post('/validate/local/' + path.name, headers=headers).status_code == 503


def test_status_warns_that_external_clients_must_be_stopped(snapshot):
    path, key = snapshot
    with client(path.parent, key) as c:
        status = c.get('/status', headers={'Authorization': 'Bearer secret'}).json()
        assert status['restore_available'] is False
        assert 'external SQLite clients' in status['maintenance_warning']
        assert 'automatic restarts' in status['maintenance_warning']


@pytest.mark.parametrize('upload', [False, True])
def test_restore_and_revoke(snapshot, upload, monkeypatch):
    from wgoctopus_orch import ownership, restore_transaction

    path, key = snapshot
    target = path.parent / 'live.db'
    if not upload:
        target.write_bytes(b'old')
    data = path.read_bytes()
    events = []
    app = recovery_api.create_recovery_app(
        token='secret', expires_at=time.monotonic() + 60, backup_dir=path.parent,
        master_key=key, expected_revision='head', database=target,
        restart=lambda: events.append('restart'))

    async def observe(scope, receive, send):
        async def record(message):
            await send(message)
            if message['type'] == 'http.response.body' and not message.get('more_body'):
                events.append('sent')
        await app(scope, receive, record)

    route = '/restore/upload' if upload else '/restore/local/' + path.name
    headers = {'Authorization': 'Bearer secret'}
    with TestClient(observe) as c:
        assert c.post(route).status_code == 401
        assert c.post(route, headers=headers).status_code == 428
        headers['X-Restore-Maintenance'] = 'external-clients-stopped'
        assert c.post('/restore/upload', headers=headers, content=b'bad').status_code == 422
        with ownership.maintenance_lock(f'sqlite:///{target}'):
            assert c.post(route, headers=headers, content=data).status_code == 409
        assert 'restart' not in events
        validate = restore_transaction.validate_snapshot

        def swap(stage, *args, **kwargs):
            validate(stage, *args, **kwargs)
            path.write_bytes(b'changed')

        monkeypatch.setattr(restore_transaction, 'validate_snapshot', swap)
        events.clear()
        response = c.post(route, headers=headers, content=data)
        assert response.json() == {'installed': True, 'quarantined': True, 'restarting': True}
        assert events == ['sent', 'restart']
        assert target.read_bytes() == data
        assert ownership.quarantine_path(target).is_file()
        assert not (target.parent / 'live.db.restore.json').exists()
        assert c.get('/status', headers=headers).status_code == 401
        assert c.post(route, headers=headers, content=data).status_code == 401


def test_recovery_restart(snapshot, monkeypatch):
    import sys

    import uvicorn
    from cryptography.fernet import Fernet

    from wgoctopus_orch import db, startup_recovery

    path, key = snapshot
    target = path.parent / 'missing'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{target}')
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', key.decode())
    monkeypatch.setenv('WGOCTOPUS_RECOVERY_BACKUP_DIR', str(path.parent))
    monkeypatch.delenv('WGOCTOPUS_AUTO_INIT', raising=False)
    monkeypatch.setattr(db, 'migration_head', lambda: 'head')
    monkeypatch.setattr(sys, 'argv', ['wgoctopus-orch'])
    tokens = iter(['first', 'second'])
    monkeypatch.setattr(recovery_api.secrets, 'token_urlsafe', lambda size: next(tokens))
    events = []

    def serve(server):
        headers = {'Authorization': 'Bearer first', 'X-Restore-Maintenance': recovery_api.ACK}
        with TestClient(server.config.app) as c:
            if events:
                assert c.get('/status', headers=headers).status_code == 401
                headers['Authorization'] = 'Bearer second'
                status = c.get('/status', headers=headers).json()
                assert status['quarantined'] and not status['restore_available']
                assert c.get('/healthz', headers=headers).status_code == 404
                assert c.post('/restore/upload', headers=headers).status_code == 503
                assert not server.should_exit
                return
            route = '/restore/local/' + path.name
            monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', Fernet.generate_key().decode())
            assert c.post(route, headers=headers).status_code == 503
            assert not target.exists() and not server.should_exit
            monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', key.decode())
            assert c.post(route, headers=headers).status_code == 200
            assert server.should_exit
        events.append('drained')

    monkeypatch.setattr(uvicorn.Server, 'run', serve)
    monkeypatch.setattr(recovery_api.os, 'execv', lambda exe, args: events.append(args))
    assert startup_recovery.select_recovery()
    assert startup_recovery.select_recovery()
    assert events == ['drained', [sys.executable, '-m', 'wgoctopus_orch']]


def test_standalone_restore_restarts_into_quarantine(snapshot, tmp_path):
    import os
    import socket
    import sqlite3
    import subprocess
    import sys
    from pathlib import Path

    import httpx

    from wgoctopus_orch import ownership
    from wgoctopus_orch.db import migration_head

    source, key = snapshot
    with sqlite3.connect(source) as db:
        db.execute('UPDATE alembic_version SET version_num = ?', (migration_head(),))
    live = tmp_path / 'live.db'
    live.write_bytes(b'corrupt database')
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, WGOCTOPUS_DATABASE_URL=f'sqlite:///{live}',
               WGOCTOPUS_DATA_DIR=str(tmp_path), WGOCTOPUS_MASTER_KEY=key.decode(),
               WGOCTOPUS_RECOVERY_PORT=str(port), WGOCTOPUS_RECOVERY_BACKUP_DIR=str(tmp_path),
               PYTHONPATH=str(Path(recovery_api.__file__).resolve().parents[1]))
    env.pop('WGOCTOPUS_MASTER_KEY_FILE', None)
    log = tmp_path / 'recovery.log'
    with log.open('w+') as output:
        process = subprocess.Popen([sys.executable, '-m', 'wgoctopus_orch', 'recovery-api',
                                    '--backup-dir', str(tmp_path), '--revision', migration_head(),
                                    '--port', str(port), '--ttl', '60'],
                                   env=env, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 40
            token = None
            with httpx.Client(base_url=f'http://127.0.0.1:{port}', trust_env=False, timeout=1) as client:
                while time.monotonic() < deadline:
                    output.seek(0)
                    lines = output.read().splitlines()
                    tokens = [line.split(': ', 1)[1] for line in lines
                              if line.startswith('Recovery bearer token (expires in ')]
                    if tokens:
                        token = tokens[0]
                        try:
                            if client.get('/status', headers={'Authorization': f'Bearer {token}'}).status_code == 200:
                                break
                        except httpx.TransportError:
                            pass
                    assert process.poll() is None, '\n'.join(lines
                    )
                    time.sleep(.1)
                else:
                    pytest.fail('standalone recovery did not start')
                headers = {'Authorization': f'Bearer {token}', 'X-Restore-Maintenance': recovery_api.ACK}
                response = client.post('/restore/local/' + source.name, headers=headers, timeout=30)
                assert response.status_code == 200, response.text
                while time.monotonic() < deadline:
                    output.seek(0)
                    lines = output.read().splitlines()
                    tokens = [line.split(': ', 1)[1] for line in lines
                              if line.startswith('Recovery bearer token (expires in ')]
                    if len(tokens) >= 2:
                        try:
                            status = client.get('/status', headers={'Authorization': f'Bearer {tokens[-1]}'})
                            if status.status_code == 200:
                                assert status.json()['quarantined']
                                break
                        except httpx.TransportError:
                            pass
                    assert process.poll() is None, '\n'.join(lines)
                    time.sleep(.1)
                else:
                    pytest.fail('restart did not enter selected recovery')
            assert 'Database quarantined; starting isolated recovery API' in '\n'.join(lines)
            assert ownership.quarantine_path(live).is_file()
            assert live.read_bytes() == source.read_bytes()
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)

def test_quarantine_release_requires_authorization_and_confirmation(snapshot):
    from wgoctopus_orch import ownership

    source, key = snapshot
    db = source.parent / 'live.db'
    db.write_bytes(source.read_bytes())
    marker = ownership.quarantine_path(db)
    marker.write_text('quarantined')
    events = []
    app = recovery_api.create_recovery_app(
        token='secret', expires_at=time.monotonic() + 60, backup_dir=source.parent,
        master_key=key, expected_revision='head', database=db, quarantined=True,
        restart=lambda: events.append('restart'))
    auth = {'Authorization': 'Bearer secret'}
    confirmation = {**auth, 'X-Confirm-Quarantine-Release': recovery_api.RELEASE_ACK}
    with TestClient(app) as c:
        assert c.post('/quarantine/release').status_code == 401
        assert c.post('/quarantine/release', headers=auth).status_code == 428
        assert marker.exists()
        journal = db.with_name(db.name + '.restore.json')
        journal.write_text('pending')
        assert c.post('/quarantine/release', headers=confirmation).status_code == 409
        journal.unlink()
        init = ownership.init_marker(db)
        init.write_text('pending')
        assert c.post('/quarantine/release', headers=confirmation).status_code == 409
        init.unlink()
        assert c.post('/quarantine/release', headers=confirmation).json() == {
            'quarantined': False, 'restarting': True}
        assert not marker.exists()
        assert events == ['restart']
        assert c.post('/quarantine/release', headers=confirmation).status_code == 401

def test_quarantine_release_expiry_and_lock(snapshot):
    from wgoctopus_orch import ownership

    source, key = snapshot
    db = source.parent / 'live.db'
    db.write_bytes(source.read_bytes())
    marker = ownership.quarantine_path(db)
    marker.write_text('quarantined')
    headers = {'Authorization': 'Bearer secret',
               'X-Confirm-Quarantine-Release': recovery_api.RELEASE_ACK}
    def app(expiry):
        return recovery_api.create_recovery_app(
            token='secret', expires_at=expiry, backup_dir=source.parent,
            master_key=key, expected_revision='head', database=db, quarantined=True,
            restart=lambda: None)
    with TestClient(app(time.monotonic() - 1)) as c:
        assert c.post('/quarantine/release', headers=headers).status_code == 401
    with TestClient(app(time.monotonic() + 60)) as c:
        with ownership.maintenance_lock(f'sqlite:///{db}', exclusive=True):
            assert c.post('/quarantine/release', headers=headers).status_code == 409
    assert marker.exists()


def test_standalone_recovery_assets_are_public_but_api_is_protected(tmp_path):
    with client(tmp_path, None) as c:
        for path, content_type in (('/recovery', 'text/html'),
                                   ('/recovery.js', 'text/javascript'),
                                   ('/recovery.css', 'text/css')):
            response = c.get(path)
            assert response.status_code == 200
            assert response.headers['content-type'].startswith(content_type)
            assert response.headers['cache-control'] == 'no-store'
            assert "frame-ancestors 'none'" in response.headers['content-security-policy']
        assert c.get('/status').status_code == 401
        assert c.post('/fresh-init').status_code == 401


def test_location_status_requires_auth_and_is_not_logged(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    recovery = tmp_path / "secret-recovery"
    scheduled = tmp_path / "secret-scheduled"
    app = recovery_api.create_recovery_app(
        token="secret", expires_at=time.monotonic() + 60,
        backup_dir=Path("secret-recovery"), scheduled_backup_dir=Path("secret-scheduled"),
        master_key=None, expected_revision="head")
    with TestClient(app) as c:
        assert c.get("/status").status_code == 401
        response = c.get("/status", headers={"Authorization": "Bearer secret"})
        assert response.headers["cache-control"] == "no-store"
        assert response.json()["recovery_backup_directory"] == str(recovery)
        assert response.json()["scheduled_backup_directory"] == str(scheduled)
    output = capsys.readouterr()
    assert str(recovery) not in output.out + output.err
    assert str(scheduled) not in output.out + output.err


def test_scheduled_backup_location_configured_and_default(tmp_path, monkeypatch):
    from wgoctopus_orch.scheduled_backup import backup_directory
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("WGOCTOPUS_DATA_DIR", raising=False)
    monkeypatch.delenv("WGOCTOPUS_BACKUP_DIR", raising=False)
    url = "sqlite:///" + str(tmp_path / "live.db")
    assert backup_directory(url) == tmp_path / "backups"
    monkeypatch.setenv("WGOCTOPUS_DATA_DIR", "relative-data")
    assert backup_directory(url) == Path("relative-data/backups")
    monkeypatch.setenv("WGOCTOPUS_BACKUP_DIR", "relative-backups")
    assert backup_directory(url) == Path("relative-backups")
