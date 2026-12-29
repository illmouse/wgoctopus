import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize(('kind', 'message'), [
    ('corrupt', 'Database corrupt'),
    ('open', 'Database open failed'),
    ('schema', 'Database schema mismatch'),
])
def test_direct_uvicorn_recovery_classification(tmp_path, kind, message):
    live = tmp_path / 'database-secret-sentinel'
    key = tmp_path / 'master.key'
    key.write_bytes(b'key-secret-sentinel')
    if kind == 'corrupt':
        live.write_bytes(b'not a sqlite database')
    else:
        with sqlite3.connect(live) as connection:
            connection.execute('CREATE TABLE alembic_version (version_num TEXT)')
            connection.execute("INSERT INTO alembic_version VALUES ('unknown-revision')")
    before = live.read_bytes()
    root = Path(__file__).resolve().parents[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=os.pathsep.join((str(tmp_path), str(root / 'src'))),
               WGOCTOPUS_DATABASE_URL=f'sqlite:///{live}',
               WGOCTOPUS_DATA_DIR=str(tmp_path), WGOCTOPUS_RECONCILER_ENABLED='false')
    if kind == 'open':
        (tmp_path / 'sitecustomize.py').write_text('''
import sqlite3
original = sqlite3.connect
def fail(database, *args, **kwargs):
    if kwargs.get('uri') and '?mode=ro' in str(database):
        error = sqlite3.OperationalError('open-secret-sentinel')
        error.sqlite_errorcode = sqlite3.SQLITE_CANTOPEN
        raise error
    return original(database, *args, **kwargs)
sqlite3.connect = fail
''')
    result = subprocess.run([sys.executable, '-m', 'uvicorn', 'wgoctopus_orch.api:create_app',
                             '--factory', '--host', '127.0.0.1', '--port', '0'],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert message in output and 'docs/backup-restore.md' in output
    assert 'secret-sentinel' not in output and 'Traceback' not in output
    if kind != 'corrupt':
        assert 'Database corrupt' not in output
    assert live.read_bytes() == before
    assert key.read_bytes() == b'key-secret-sentinel'
