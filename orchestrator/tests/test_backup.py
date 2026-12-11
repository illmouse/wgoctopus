import shutil
import sqlite3
import stat
import sys

import pytest
from sqlalchemy import select

from wgoctopus_orch import backup, keystore
from wgoctopus_orch.__main__ import main
from wgoctopus_orch.crypto import set_default_crypto
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import Node

CLEAR = (
    "WGOCTOPUS_DATABASE_URL",
    "WGOCTOPUS_DATA_DIR",
    "WGOCTOPUS_MASTER_KEY",
    "WGOCTOPUS_MASTER_KEY_FILE",
)


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in CLEAR:
        monkeypatch.delenv(name, raising=False)
    set_default_crypto(None)
    yield
    set_default_crypto(None)


def _migrated(tmp_path):
    path = tmp_path / "live.db"
    url = f"sqlite:///{path}"
    upgrade_to_head(url)
    return url, path


def test_online_backup_captures_committed_wal_and_skips_uncommitted(tmp_path):
    url, live_path = _migrated(tmp_path)
    live = sqlite3.connect(live_path)
    try:
        assert live.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        live.execute("PRAGMA wal_autocheckpoint=0")
        live.execute(
            "INSERT INTO events (ts, kind, subject, data) "
            "VALUES (CURRENT_TIMESTAMP, 'committed', '1', '{}')"
        )
        live.commit()
        live.execute(
            "INSERT INTO events (ts, kind, subject, data) "
            "VALUES (CURRENT_TIMESTAMP, 'uncommitted', '1', '{}')"
        )
        assert (tmp_path / "live.db-wal").stat().st_size > 0

        dest = tmp_path / "snapshot.db"
        result = backup.create_backup(url, dest)
    finally:
        live.rollback()
        live.close()

    assert result["integrity"] == "ok" and result["schema_version"]
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    snapshot = sqlite3.connect(dest)
    try:
        assert {row[0] for row in snapshot.execute("SELECT kind FROM events")} == {"committed"}
        assert snapshot.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert snapshot.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    finally:
        snapshot.close()


def test_backup_never_overwrites_unless_forced_and_rejects_live_destination(tmp_path):
    url, live_path = _migrated(tmp_path)
    dest = tmp_path / "snapshot.db"
    backup.create_backup(url, dest)
    original = dest.read_bytes()

    with pytest.raises(backup.BackupError, match="exists"):
        backup.create_backup(url, dest)
    assert dest.read_bytes() == original

    backup.create_backup(url, dest, force=True)
    with pytest.raises(backup.BackupError, match="live database"):
        backup.create_backup(url, live_path)


def test_backup_refuses_live_database_sidecars_as_destination(tmp_path):
    url, live_path = _migrated(tmp_path)
    for suffix in backup.SIDECAR_SUFFIXES:
        with pytest.raises(backup.BackupError, match="live SQLite sidecar"):
            backup.create_backup(url, live_path.with_name(live_path.name + suffix))


def test_backup_refuses_destination_with_existing_sidecars(tmp_path):
    url, _live_path = _migrated(tmp_path)
    dest = tmp_path / "snapshot.db"
    dest.with_name(dest.name + "-wal").write_bytes(b"stale")
    with pytest.raises(backup.BackupError, match="sidecar files"):
        backup.create_backup(url, dest)
    assert not dest.exists()

    existing = tmp_path / "existing.db"
    backup.create_backup(url, existing)
    existing.with_name(existing.name + "-shm").write_bytes(b"stale")
    with pytest.raises(backup.BackupError, match="sidecar files"):
        backup.create_backup(url, existing, force=True)


def test_backup_rejects_symlink_destination(tmp_path):
    url, _live_path = _migrated(tmp_path)
    target = tmp_path / "target.db"
    target.write_bytes(b"do not touch")
    link = tmp_path / "link.db"
    link.symlink_to(target)

    with pytest.raises(backup.BackupError, match="symbolic link"):
        backup.create_backup(url, link, force=True)
    assert target.read_bytes() == b"do not touch"
    assert link.is_symlink()


def test_sqlite_path_maps_production_absolute_url(tmp_path):
    database = tmp_path / "prod.db"
    database.touch()
    assert backup.sqlite_path(f"sqlite:///{database}") == database.resolve()
    assert backup.sqlite_path(f"sqlite+pysqlite:///{database}") == database.resolve()


def test_missing_source_is_not_created(tmp_path):
    missing = tmp_path / "missing.db"
    dest = tmp_path / "snapshot.db"
    with pytest.raises(backup.BackupError, match="not found"):
        backup.create_backup(f"sqlite:///{missing}", dest)
    assert not missing.exists()
    assert not dest.exists()
    assert not (tmp_path / "missing.db-wal").exists()


def test_backup_rejects_unsupported_sources(tmp_path):
    with pytest.raises(backup.BackupError, match="SQLite only"):
        backup.create_backup("postgresql://user@host/db", tmp_path / "snapshot.db")
    with pytest.raises(backup.BackupError, match="in-memory"):
        backup.create_backup("sqlite://", tmp_path / "snapshot.db")


def test_restored_snapshot_opens_with_saved_master_key(tmp_path, monkeypatch):
    url, _live_path = _migrated(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("WGOCTOPUS_DATA_DIR", str(data))
    engine = make_engine(url)
    try:
        factory = make_session_factory(engine)
        crypto = keystore.load_crypto(factory, data)
        encrypted = crypto.encrypt("agent-token")
        with factory.begin() as session:
            session.add(
                Node(
                    name="n",
                    ssh_host="h",
                    ssh_user="u",
                    mgmt_mode="push",
                    agent_token_enc=encrypted,
                )
            )
    finally:
        engine.dispose()

    snapshot = tmp_path / "snapshot.db"
    backup.create_backup(url, snapshot)

    restore = tmp_path / "restore"
    restore.mkdir()
    restored_db = restore / "wgoctopus.db"
    shutil.copyfile(snapshot, restored_db)
    shutil.copyfile(data / "master.key", restore / "master.key")
    (restore / "master.key").chmod(0o600)

    restored_engine = make_engine(f"sqlite:///{restored_db}")
    try:
        restored_factory = make_session_factory(restored_engine)
        restored = keystore.load_crypto(restored_factory, restore)
        with restored_factory() as session:
            token = session.scalar(select(Node.agent_token_enc).where(Node.name == "n"))
        assert restored.decrypt(token) == "agent-token"
        with restored_engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA integrity_check").scalar() == "ok"
    finally:
        restored_engine.dispose()


def test_backup_cli_writes_snapshot_and_refuses_overwrite(tmp_path, monkeypatch, capsys):
    url, _live_path = _migrated(tmp_path)
    dest = tmp_path / "snapshot.db"

    def run():
        argv = ["wgoctopus-orch", "backup", "--db", url, "--out", str(dest)]
        monkeypatch.setattr(sys, "argv", argv)
        return main()

    assert run() == 0
    out, err = capsys.readouterr()
    assert "integrity ok" in out and "master key" in err and dest.exists()
    assert run() == 1
    _out, err = capsys.readouterr()
    assert "exists" in err and "--force" in err
