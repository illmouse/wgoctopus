import sqlite3

import pytest
from cryptography.fernet import Fernet

from wgoctopus_orch.keystore import CANARY_PLAIN
from wgoctopus_orch.recovery_validation import SnapshotValidationError, validate_snapshot


@pytest.fixture
def snapshot(tmp_path):
    path = tmp_path / 'snapshot.db'
    master, dek = Fernet.generate_key(), Fernet.generate_key()
    from wgoctopus_orch.db import upgrade_to_head

    import shutil

    migrated = tmp_path / 'migrated' / 'source.db'
    migrated.parent.mkdir()
    upgrade_to_head(f'sqlite:///{migrated}')
    shutil.copyfile(migrated, path)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE alembic_version SET version_num = 'head'")
        db.execute("INSERT INTO settings (key, value, encrypted, source, updated_at) VALUES ('fixture', '1', 0, 'db', CURRENT_TIMESTAMP)")
        db.execute('INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, '
                   'is_active, created_at) VALUES (?, ?, ?, ?, 1, CURRENT_TIMESTAMP)', (
            1, Fernet(master).encrypt(dek).decode(),
            Fernet(dek).encrypt(CANARY_PLAIN.encode()).decode(), 'fixture'))
    return path, master


def test_valid_snapshot_and_wrong_key_preserve_file(snapshot):
    path, key = snapshot
    before = path.read_bytes()
    validate_snapshot(path, key, expected_revision='head')
    with pytest.raises(SnapshotValidationError):
        validate_snapshot(path, Fernet.generate_key(), expected_revision='head')
    assert path.read_bytes() == before
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT value FROM settings WHERE key='fixture'").fetchone() == (1,)


def test_rejects_bad_revision_and_sidecar(snapshot):
    path, key = snapshot
    with pytest.raises(SnapshotValidationError):
        validate_snapshot(path, key, expected_revision='other')
    path.with_name(path.name + '-wal').write_bytes(b'wal')
    with pytest.raises(SnapshotValidationError):
        validate_snapshot(path, key, expected_revision='head')


def test_rejects_corruption_and_no_active_keys(snapshot):
    path, key = snapshot
    with sqlite3.connect(path) as db:
        db.execute('UPDATE crypto_keys SET is_active = 0')
    with pytest.raises(SnapshotValidationError):
        validate_snapshot(path, key, expected_revision='head')
    path.write_bytes(b'not sqlite')
    with pytest.raises(SnapshotValidationError):
        validate_snapshot(path, key, expected_revision='head')


def test_rejects_missing_application_schema(snapshot):
    path, key = snapshot
    with sqlite3.connect(path) as db:
        db.execute('DROP TABLE settings')
    with pytest.raises(SnapshotValidationError, match='schema'):
        validate_snapshot(path, key, expected_revision='head')


@pytest.mark.parametrize('change', [
    'DROP INDEX ix_nodes_ssh_key_id',
    'CREATE TABLE unexpected (id INTEGER)',
    'CREATE TRIGGER unexpected_trigger AFTER INSERT ON settings BEGIN SELECT 1; END',
])
def test_rejects_changed_schema(snapshot, change):
    path, key = snapshot
    with sqlite3.connect(path) as db:
        db.execute(change)
    with pytest.raises(SnapshotValidationError, match='schema'):
        validate_snapshot(path, key, expected_revision='head')


def test_rejects_foreign_key_violations(snapshot):
    path, key = snapshot
    with sqlite3.connect(path) as db:
        db.execute('INSERT INTO user_instance_access (user_id, instance_id) VALUES (99999, 99999)')
    with pytest.raises(SnapshotValidationError, match='foreign key'):
        validate_snapshot(path, key, expected_revision='head')


def test_cross_process_hash_seeds(tmp_path):
    import os
    import subprocess
    import sys

    path = tmp_path / 'cross-process.db'
    key = Fernet.generate_key()
    dek = Fernet.generate_key()
    script = '''
import sqlite3, sys
from wgoctopus_orch.db import upgrade_to_head
upgrade_to_head('sqlite:///' + sys.argv[1])
with sqlite3.connect(sys.argv[1]) as db:
    db.execute("UPDATE alembic_version SET version_num = 'head'")
    db.execute("INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, is_active, created_at) VALUES (1, ?, ?, 'test', 1, CURRENT_TIMESTAMP)", sys.argv[2:])
'''
    env = dict(os.environ, PYTHONHASHSEED='1')
    subprocess.run([sys.executable, '-c', script, str(path),
                    Fernet(key).encrypt(dek).decode(),
                    Fernet(dek).encrypt(CANARY_PLAIN.encode()).decode()],
                   env=env, check=True, capture_output=True, text=True)
    check = '''
import sys
from pathlib import Path
from wgoctopus_orch.recovery_validation import validate_snapshot
validate_snapshot(Path(sys.argv[1]), sys.argv[2].encode(), expected_revision='head')
'''
    for seed in ('2', '3', '4', '5', '20'):
        result = subprocess.run([sys.executable, '-c', check, str(path), key.decode()],
                                env=dict(os.environ, PYTHONHASHSEED=seed),
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stderr


def test_table_constraint_order_and_changes():
    from wgoctopus_orch.recovery_validation import _schema

    def schema(ddl):
        with sqlite3.connect(':memory:') as db:
            db.execute(ddl)
            return _schema(db)

    base = "CREATE TABLE sample (id INTEGER NOT NULL DEFAULT 1, value TEXT, CHECK (value != 'a,b'), UNIQUE (value), FOREIGN KEY (id) REFERENCES parent(id))"
    reordered = "CREATE TABLE sample (id INTEGER NOT NULL DEFAULT 1, value TEXT, FOREIGN KEY (id) REFERENCES parent(id), CHECK (value != 'a,b'), UNIQUE (value))"
    assert schema(base) == schema(reordered)
    for old, new in [('NOT NULL', ''), ('DEFAULT 1', 'DEFAULT 2'),
                     ('INTEGER', 'TEXT'), ("'a,b'", "'a,c'"),
                     ('UNIQUE (value)', 'UNIQUE (id)'),
                     ('REFERENCES parent(id)', 'REFERENCES other(id)')]:
        assert schema(base) != schema(base.replace(old, new))
