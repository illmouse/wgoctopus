import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from test_recovery_validation import snapshot as snapshot  # noqa: F401

from wgoctopus_orch import db, restore_transaction as tx


@pytest.mark.parametrize('case', ['wrong_key', 'bad_revision', 'bad_journal'])
def test_pending_restore_startup_classification(tmp_path, monkeypatch, snapshot, case):
    source, key = snapshot
    with sqlite3.connect(source) as conn:
        conn.execute('UPDATE alembic_version SET version_num = ?', (db.migration_head(),))
    live = tmp_path / 'live.db'
    live.write_bytes(b'old database bytes')
    original_write = tx._write

    def interrupt(journal, record):
        original_write(journal, record)
        raise InterruptedError

    with monkeypatch.context() as patch:
        patch.setattr(tx, '_write', interrupt)
        with pytest.raises(InterruptedError):
            tx.restore(live, source, key, expected_revision=db.migration_head(), maintenance=True)
    journal = tmp_path / 'live.db.restore.json'
    stage, = tmp_path.glob('live.db.stage.*')
    if case == 'bad_revision':
        stage.chmod(0o600)
        with sqlite3.connect(stage) as conn:
            conn.execute("UPDATE alembic_version SET version_num = 'invalid'")
        record = tx._read(journal, live)
        record['new'] = tx._identity(stage)
        tx._write(journal, record)
    elif case == 'bad_journal':
        journal.write_bytes(b'corrupt journal')
    before = {p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}
    wrong_key = Fernet.generate_key()
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'),
               WGOCTOPUS_DATABASE_URL=f'sqlite:///{live}',
               WGOCTOPUS_DATA_DIR=str(tmp_path),
               WGOCTOPUS_MASTER_KEY=(wrong_key if case == 'wrong_key' else key).decode())
    result = subprocess.run([sys.executable, '-m', 'wgoctopus_orch'], cwd=tmp_path,
                            env=env, capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode == 1
    message = 'Master key could not be loaded or verified'
    assert (message in output) == (case == 'wrong_key')
    assert 'Database preparation or recovery failed' in output if case != 'wrong_key' else True
    assert key.decode() not in output and wrong_key.decode() not in output
    assert {p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()} == before
    if case == 'wrong_key':
        tx.recover(live, key, expected_revision=db.migration_head(), maintenance=True)
        assert live.read_bytes() == source.read_bytes()
