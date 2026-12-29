import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from cryptography.fernet import Fernet

from wgoctopus_orch import db, keystore


def environment(tmp_path):
    root = Path(__file__).resolve().parents[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=str(root / 'src'), WGOCTOPUS_DATABASE_URL=f'sqlite:///{tmp_path / "live"}',
               WGOCTOPUS_DATA_DIR=str(tmp_path), WGOCTOPUS_RECONCILER_ENABLED='false')
    return env


@pytest.mark.parametrize('phase', ['module', 'factory', 'lifespan', 'lifespan_exception'])
def test_startup_exception_is_sanitized_and_preserves_files(tmp_path, phase):
    live = tmp_path / 'live'
    live.write_bytes(b'database sentinel')
    key = tmp_path / 'master.key'
    key.write_bytes(b'key sentinel')
    env = environment(tmp_path)
    secret = 'injected-very-secret-value'
    env['TEST_INJECTED_SECRET'] = secret
    script = '''
import os, runpy, sys, types
from wgoctopus_orch import startup_recovery
startup_recovery.select_recovery = lambda **kwargs: False
phase = sys.argv[1]
secret = os.environ['TEST_INJECTED_SECRET']
if phase == 'module':
    sys.modules['wgoctopus_orch.api'] = None
else:
    module = types.ModuleType('wgoctopus_orch.api')
    module._RECOVERY_MESSAGES = {}
    def factory(**kwargs):
        if phase == 'factory':
            raise RuntimeError(secret)
        async def app(scope, receive, send):
            await receive()
            if phase == 'lifespan_exception':
                raise RuntimeError(secret)
            await send({'type': 'lifespan.startup.failed', 'message': secret})
        return app
    module.create_app = factory
    sys.modules['wgoctopus_orch.api'] = module
sys.argv = ['wgoctopus_orch']
runpy.run_module('wgoctopus_orch', run_name='__main__')
'''
    result = subprocess.run([sys.executable, '-c', script, phase], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert ('Application startup failed' if phase.startswith('lifespan') else 'Application factory or configuration failed') in output
    assert 'offline procedure' in output
    assert secret not in output and 'Traceback' not in output
    assert live.read_bytes() == b'database sentinel'
    assert key.read_bytes() == b'key sentinel'


def test_real_bootstrap_failure_does_not_log_secret_key(tmp_path):
    secret = 'bootstrap-secret-sentinel'
    bootstrap_file = tmp_path / 'bootstrap.yaml'
    bootstrap_file.write_text(f'version: 1\nsettings:\n  values:\n    {secret}: invalid\n')
    env = environment(tmp_path)
    env.update(WGOCTOPUS_AUTO_INIT='true', WGOCTOPUS_BOOTSTRAP_FILE=str(bootstrap_file))
    result = subprocess.run([sys.executable, '-m', 'wgoctopus_orch'], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert 'Bootstrap configuration failed' in output
    assert 'Application startup failed' in output
    assert secret not in output and 'Traceback' not in output


@pytest.mark.parametrize('kind', ['runtime', 'dbapi'])
def test_unexpected_migration_failure_is_categorized_without_secret(tmp_path, kind):
    env = environment(tmp_path)
    env.update(WGOCTOPUS_AUTO_INIT='true', TEST_INJECTED_SECRET='migration-secret-sentinel')
    script = '''
import os, runpy, sys
from sqlalchemy.exc import DBAPIError
from wgoctopus_orch import db
secret = os.environ['TEST_INJECTED_SECRET']
kind = sys.argv[1]
def fail(url):
    if kind == 'dbapi':
        raise DBAPIError('statement', {}, RuntimeError(secret))
    raise RuntimeError(secret)
db.upgrade_to_head = fail
sys.argv = ['wgoctopus_orch']
runpy.run_module('wgoctopus_orch', run_name='__main__')
'''
    result = subprocess.run([sys.executable, '-c', script, kind], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert 'Database migration failed' in output
    assert 'Database access error' not in output
    assert 'offline procedure' in output
    assert env['TEST_INJECTED_SECRET'] not in output and 'Traceback' not in output
    assert not (tmp_path / 'live').exists()


def test_invalid_database_url_is_categorized(tmp_path):
    env = environment(tmp_path)
    env['WGOCTOPUS_DATABASE_URL'] = 'postgresql://user:secret-value@localhost/db'
    result = subprocess.run([sys.executable, '-m', 'wgoctopus_orch'], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert 'Database or recovery configuration error' in output
    assert 'offline procedure' in output
    assert 'secret-value' not in output and 'Traceback' not in output


def test_wrong_key_preserves_database_and_key(tmp_path):
    url = f'sqlite:///{tmp_path / "live"}'
    db.upgrade_to_head(url)
    engine = db.make_engine(url)
    sessions = db.make_session_factory(engine)
    keystore.load_crypto(sessions, tmp_path)
    engine.dispose()
    live = tmp_path / 'live'
    key = tmp_path / 'master.key'
    before_db, before_key = live.read_bytes(), key.read_bytes()
    env = environment(tmp_path)
    env['WGOCTOPUS_MASTER_KEY'] = Fernet.generate_key().decode()
    result = subprocess.run([sys.executable, '-m', 'wgoctopus_orch'], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode != 0
    assert 'Master key could not be loaded or verified' in result.stderr
    assert env['WGOCTOPUS_MASTER_KEY'] not in result.stderr
    assert live.read_bytes() == before_db
    assert key.read_bytes() == before_key


def test_corrupt_database_invalid_key_starts_listener(tmp_path):
    live = tmp_path / 'live'
    live.write_bytes(b'corrupt database')
    key = tmp_path / 'master.key'
    key.write_text('invalid-secret-key')
    key.chmod(0o600)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    env = environment(tmp_path)
    env['WGOCTOPUS_RECOVERY_PORT'] = str(port)
    log = tmp_path / 'log'
    with log.open('w') as stream, subprocess.Popen(
        [sys.executable, '-m', 'wgoctopus_orch'], cwd=tmp_path, env=env,
        stdout=stream, stderr=subprocess.STDOUT,
    ) as process, httpx.Client(base_url=f'http://127.0.0.1:{port}', trust_env=False, timeout=1) as client:
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                assert process.poll() is None, log.read_text()
                try:
                    response = client.get('/livez')
                    break
                except httpx.TransportError:
                    time.sleep(.1)
            else:
                pytest.fail('recovery did not start')
            assert response.status_code == 200
            assert 'Master key unavailable or invalid' in log.read_text()
            assert f'Recovery listener: http://127.0.0.1:{port}/' in log.read_text()
            assert 'invalid-secret-key' not in log.read_text()
            assert live.read_bytes() == b'corrupt database'
            assert key.read_text() == 'invalid-secret-key'
        finally:
            process.terminate()
            process.wait(timeout=10)


def test_direct_uvicorn_factory_bootstrap_failure_hides_secret(tmp_path):
    secret = 'direct-factory-secret-sentinel'
    bootstrap_file = tmp_path / 'bootstrap.yaml'
    bootstrap_file.write_text(f'version: 1\nsettings:\n  values:\n    {secret}: invalid\n')
    env = environment(tmp_path)
    env['WGOCTOPUS_BOOTSTRAP_FILE'] = str(bootstrap_file)
    db.upgrade_to_head(env['WGOCTOPUS_DATABASE_URL'])
    result = subprocess.run(
        [sys.executable, '-m', 'uvicorn', 'wgoctopus_orch.api:create_app', '--factory',
         '--host', '127.0.0.1', '--port', '0'],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert 'Bootstrap configuration failed' in output
    assert secret not in output
    assert 'BootstrapError' not in output


@pytest.mark.parametrize(('variable', 'value', 'category'), [
    ('WGOCTOPUS_ALERT_KINDS', 'direct-secret-sentinel', 'Application settings configuration failed'),
    ('WGOCTOPUS_DATABASE_URL', 'postgresql://user:direct-secret-sentinel@localhost/db',
     'Database configuration error'),
])
def test_direct_uvicorn_factory_construction_is_sanitized(tmp_path, variable, value, category):
    env = environment(tmp_path)
    env[variable] = value
    result = subprocess.run(
        [sys.executable, '-m', 'uvicorn', 'wgoctopus_orch.api:create_app', '--factory',
         '--host', '127.0.0.1', '--port', '0'],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30,
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert category in output
    assert 'docs/backup-restore.md' in output
    assert 'direct-secret-sentinel' not in output


def test_unexpected_factory_construction_error_is_sanitized(monkeypatch):
    import traceback

    from wgoctopus_orch import api

    def fail(**kwargs):
        raise ValueError('unexpected-factory-secret')

    monkeypatch.setattr(api, '_create_app', fail)
    with pytest.raises(RuntimeError, match='Application factory construction failed') as error:
        api.create_app()
    rendered = ''.join(traceback.format_exception(error.value))
    assert 'unexpected-factory-secret' not in rendered
    assert 'docs/backup-restore.md' in rendered


def test_database_access_failure_is_not_reported_as_migration(tmp_path):
    env = environment(tmp_path)
    env.update(WGOCTOPUS_AUTO_MIGRATE='false', TEST_INJECTED_SECRET='access-secret-sentinel')
    db.upgrade_to_head(env['WGOCTOPUS_DATABASE_URL'])
    script = '''
import os, runpy, sqlite3, sys
from wgoctopus_orch import db
def fail(url):
    raise sqlite3.OperationalError(os.environ['TEST_INJECTED_SECRET'])
db.make_engine = fail
sys.argv = ['wgoctopus_orch']
runpy.run_module('wgoctopus_orch', run_name='__main__')
'''
    result = subprocess.run([sys.executable, '-c', script], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert 'Database access error' in output
    assert 'Database migration failed' not in output
    assert 'offline procedure' in output
    assert env['TEST_INJECTED_SECRET'] not in output and 'Traceback' not in output


def test_direct_uvicorn_factory_unexpected_lifespan_error_is_sanitized(tmp_path):
    env = environment(tmp_path)
    env['TEST_INJECTED_SECRET'] = 'lifecycle-secret-sentinel'
    db.upgrade_to_head(env['WGOCTOPUS_DATABASE_URL'])
    script = '''
import os, runpy, sys
from wgoctopus_orch import api
async def fail(sessions):
    raise RuntimeError(os.environ['TEST_INJECTED_SECRET'])
api.open_manager = fail
sys.argv = ['uvicorn', 'wgoctopus_orch.api:create_app', '--factory',
            '--host', '127.0.0.1', '--port', '0']
runpy.run_module('uvicorn', run_name='__main__')
'''
    result = subprocess.run([sys.executable, '-c', script], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert 'Application startup failed' in output
    assert 'docs/backup-restore.md' in output
    assert env['TEST_INJECTED_SECRET'] not in output


@pytest.mark.parametrize('error_type', [__import__('asyncio').CancelledError, SystemExit, KeyboardInterrupt])
def test_lifespan_preserves_base_exceptions_and_disposes_engine(tmp_path, monkeypatch, error_type):
    import asyncio

    from wgoctopus_orch import api

    env = environment(tmp_path)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', env['WGOCTOPUS_DATABASE_URL'])
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    db.upgrade_to_head(env['WGOCTOPUS_DATABASE_URL'])
    disposed = []
    make_engine = api.make_engine

    def tracked_engine(url):
        engine = make_engine(url)
        dispose = engine.dispose
        def tracked_dispose():
            disposed.append(True)
            dispose()
        engine.dispose = tracked_dispose
        return engine

    async def fail(sessions, *, owner=None):
        assert owner is not None
        raise error_type()

    monkeypatch.setattr(api, 'make_engine', tracked_engine)
    monkeypatch.setattr(api, 'open_manager', fail)
    app = api.create_app()

    async def run():
        async with app.router.lifespan_context(app):
            pytest.fail('startup unexpectedly succeeded')

    with pytest.raises(error_type):
        asyncio.run(run())
    assert disposed == [True]


def test_factory_database_access_error_is_categorized(monkeypatch):
    import sqlite3
    import traceback
    from wgoctopus_orch import api

    def fail(**kwargs):
        raise sqlite3.OperationalError('private-database-detail')

    monkeypatch.setattr(api, '_create_app', fail)
    with pytest.raises(RuntimeError, match='Database access error') as error:
        api.create_app()
    rendered = ''.join(traceback.format_exception(error.value))
    assert 'docs/backup-restore.md' in rendered
    assert 'private-database-detail' not in rendered


@pytest.mark.asyncio
async def test_missing_database_points_to_recovery_docs(tmp_path, monkeypatch):
    from wgoctopus_orch import api

    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{tmp_path / "missing"}')
    monkeypatch.delenv('WGOCTOPUS_AUTO_INIT', raising=False)
    app = api.create_app(migrate=False)
    with pytest.raises(RuntimeError, match='Database missing.*docs/backup-restore.md'):
        async with app.router.lifespan_context(app):
            pytest.fail('startup unexpectedly succeeded')


def test_direct_uvicorn_missing_database_is_classified(tmp_path):
    env = environment(tmp_path)
    env['WGOCTOPUS_DATABASE_URL'] = f'sqlite:///{tmp_path / "missing-secret-sentinel"}'
    key = tmp_path / 'master.key'
    key.write_bytes(b'key sentinel')
    result = subprocess.run([sys.executable, '-m', 'uvicorn', 'wgoctopus_orch.api:create_app',
                             '--factory', '--host', '127.0.0.1', '--port', '0'],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert 'Database missing' in output and 'docs/backup-restore.md' in output
    assert 'missing-secret-sentinel' not in output and 'Traceback' not in output
    assert not (tmp_path / 'missing-secret-sentinel').exists()
    assert key.read_bytes() == b'key sentinel'


@pytest.mark.asyncio
@pytest.mark.parametrize('metadata', [{}, {'asgi': {'version': '3.0'}}, {'asgi': None}, {'custom': 'adapter'}])
@pytest.mark.parametrize('phase', ['startup', 'shutdown'])
async def test_lifespan_protocol_sanitizes_scope_variants(metadata, phase):
    from contextlib import asynccontextmanager
    from wgoctopus_orch.api import _SafeServerApp

    @asynccontextmanager
    async def lifespan(app):
        if phase == 'startup':
            raise RuntimeError('private-protocol-secret')
        yield
        raise RuntimeError('private-protocol-secret')

    app = _SafeServerApp(lifespan=lifespan)
    events = iter([{'type': 'lifespan.startup'}, {'type': 'lifespan.shutdown'}])
    messages = []
    async def receive():
        return next(events)
    async def send(message):
        messages.append(message)
    import asyncio
    with pytest.raises(RuntimeError, match=f'Application {phase} failed') as error:
        await asyncio.wait_for(app({'type': 'lifespan', **metadata}, receive, send), timeout=2)
    assert 'private-protocol-secret' not in str(error.value)
    assert messages[-1]['type'] == f'lifespan.{phase}.failed'
    assert f'Application {phase} failed' in messages[-1]['message']
    assert 'private-protocol-secret' not in repr(messages)


def test_testclient_lifespan_failure_does_not_hang():
    code = '''
from contextlib import asynccontextmanager
from fastapi.testclient import TestClient
from wgoctopus_orch.api import _SafeServerApp

for phase in ("startup", "shutdown"):
    @asynccontextmanager
    async def lifespan(app):
        if phase == "startup":
            raise RuntimeError("private-client-secret")
        yield
        raise RuntimeError("private-client-secret")

    try:
        with TestClient(_SafeServerApp(lifespan=lifespan)):
            pass
    except RuntimeError as exc:
        assert f"Application {phase} failed" in str(exc)
        assert "private-client-secret" not in str(exc)
    else:
        raise AssertionError(f"{phase} failure was suppressed")
'''
    result = subprocess.run([sys.executable, '-X', 'faulthandler', '-c', code],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'private-client-secret' not in result.stderr
