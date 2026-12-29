import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize('kind', ['missing', 'invalid', 'unreadable'])
def test_pending_restore_key_failure_preserves_files(tmp_path, kind):
    live = tmp_path / 'live.db'
    journal = tmp_path / 'live.db.restore.json'
    stage = tmp_path / 'staged.db'
    live.write_bytes(b'original database')
    journal.write_bytes(b'pending restore record')
    stage.write_bytes(b'original staged database')
    env = {k: v for k, v in os.environ.items() if not k.startswith('WGOCTOPUS_')}
    env.update(PYTHONPATH=str(Path(__file__).resolve().parents[1] / 'src'),
               WGOCTOPUS_DATABASE_URL=f'sqlite:///{live}',
               WGOCTOPUS_DATA_DIR=str(tmp_path))
    secret = 'sensitive-invalid-master-key'
    if kind == 'invalid':
        env['WGOCTOPUS_MASTER_KEY'] = secret
    elif kind == 'unreadable':
        # Reading a directory as a key file fails even when tests run as root.
        key_path = tmp_path / 'sensitive-key-path'
        key_path.mkdir(mode=0o700)
        env['WGOCTOPUS_MASTER_KEY_FILE'] = str(key_path)
    before = {p.name: p.read_bytes() for p in (live, journal, stage)}
    names = {p.name for p in tmp_path.iterdir()}
    result = subprocess.run([sys.executable, '-m', 'wgoctopus_orch'], cwd=tmp_path,
                            env=env, capture_output=True, text=True, timeout=30)
    output = result.stdout + result.stderr
    assert result.returncode == 1
    assert 'Master key could not be loaded or verified' in output
    assert 'ownership' not in output.lower()
    assert secret not in output
    assert 'sensitive-key-path' not in output
    assert {p.name for p in tmp_path.iterdir()} == names
    assert {p.name: p.read_bytes() for p in (live, journal, stage)} == before
