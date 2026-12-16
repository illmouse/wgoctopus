import multiprocessing
import os
import tempfile
from pathlib import Path

import pytest

from wgoctopus_orch import provision_journal as journal


@pytest.fixture
def state(monkeypatch):
    # Ownership substitution is only for local unprivileged filesystem tests.
    real_fstat = os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        values = list(info)
        if info.st_uid == os.getuid():
            values[4] = 0
            if Path(os.readlink(f'/proc/self/fd/{fd}')) in Path.home().parents:
                values[0] &= ~0o022
        return os.stat_result(values)

    monkeypatch.setattr(journal.os, "fstat", fstat)
    with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
        yield Path(directory) / "state"


def test_roundtrip_and_corruption(state):
    with journal.open_journal(state, "alice") as entry:
        assert entry.load() is None
        entry.store({"phase": "started"})
        assert entry.load() == {"phase": "started"}
        path = state / "alice.json"
        for data in (b"{", b"[]", b"\xff", b"x" * 65537):
            path.write_bytes(data)
            with pytest.raises((ValueError, TypeError, UnicodeError)):
                entry.load()


@pytest.mark.parametrize("name", ["../alice", ".", "a/b", "A", "a" * 33])
def test_invalid_account(state, name):
    with pytest.raises(ValueError), journal.open_journal(state, name):
        pass


def test_symlinks_hardlinks_and_permissions(state, tmp_path):
    with journal.open_journal(state, "alice") as entry:
        entry.store({"a": 1})
        path = state / "alice.json"
        path.chmod(0o644)
        with pytest.raises(PermissionError):
            entry.load()
        path.chmod(0o600)
        link = tmp_path / "link"
        os.link(path, link)
        with pytest.raises(PermissionError):
            entry.load()
        link.unlink()
        path.unlink()
        path.symlink_to(link)
        with pytest.raises(OSError):
            entry.load()
    (state / ".lock").unlink()
    (state / ".lock").symlink_to(link)
    with pytest.raises(OSError), journal.open_journal(state, "alice"):
        pass


@pytest.mark.parametrize("operation", ["fsync", "replace"])
def test_failure_preserves_old_data(state, monkeypatch, operation):
    with journal.open_journal(state, "alice") as entry:
        entry.store({"version": 1})
        with monkeypatch.context() as patch:
            def fail(*args, **kwargs):
                raise OSError("injected failure")

            patch.setattr(journal.os, operation, fail)
            with pytest.raises(OSError):
                entry.store({"version": 2})
        assert entry.load() == {"version": 1}
        assert not list(state.glob(".tmp-*"))


def _wait_for_lock(state, ready, acquired):
    real_fstat = os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        values = list(info)
        if info.st_uid == os.getuid():
            values[4] = 0
            if Path(os.readlink(f'/proc/self/fd/{fd}')) in Path.home().parents:
                values[0] &= ~0o022
        return os.stat_result(values)

    journal.os.fstat = fstat
    ready.set()
    with journal.open_journal(state, "alice"):
        acquired.set()


def test_process_lock_exclusion(state):
    context = multiprocessing.get_context("spawn")
    ready, acquired = context.Event(), context.Event()
    process = context.Process(target=_wait_for_lock, args=(state, ready, acquired))
    try:
        with journal.open_journal(state, "alice"):
            process.start()
            assert ready.wait(5)
            assert not acquired.wait(0.3)
        assert acquired.wait(5)
    finally:
        process.join(3)
        if process.is_alive():
            process.terminate()
            process.join(3)
    assert process.exitcode == 0


def test_directory_sync_failure_after_replace_is_uncertain(state, monkeypatch):
    with journal.open_journal(state, 'alice') as entry:
        entry.store({'version': 1})
        sync = journal.os.fsync

        def fail_directory(fd):
            if fd == entry._fd:
                raise OSError('directory sync failed')
            sync(fd)

        monkeypatch.setattr(journal.os, 'fsync', fail_directory)
        with pytest.raises(OSError, match='directory sync failed'):
            entry.store({'version': 2})
        with pytest.raises(OSError, match='directory sync failed'):
            entry.load()
        monkeypatch.setattr(journal.os, 'fsync', sync)
        assert entry.load() == {'version': 2}
