import os
import subprocess
import sys
from pathlib import Path

import pytest

from wgoctopus_orch.ownership import OwnershipBusy, OwnershipError, acquire


def url(path):
    return f"sqlite:///{path}"


def test_two_processes_aliases_and_release(tmp_path):
    db = tmp_path / "db.sqlite"
    db.touch()
    alias = tmp_path / "alias.sqlite"
    alias.symlink_to(db)
    script = (
        "from wgoctopus_orch.ownership import acquire, OwnershipBusy\n"
        "import sys\n"
        "try:\n with acquire(sys.argv[1]): print('acquired', flush=True)\n"
        "except OwnershipBusy: print('busy', flush=True)\n"
    )
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))

    def child(path):
        return subprocess.run([sys.executable, "-c", script, url(path)], env=env,
                              check=True, capture_output=True, text=True, timeout=10).stdout.strip()

    owner = acquire(url(db))
    sidecar = owner.sidecar
    inode = sidecar.stat().st_ino
    assert child(alias) == "busy"
    with pytest.raises(OwnershipBusy):
        acquire(url(tmp_path / "." / "db.sqlite"))
    owner.release()
    owner.release()
    assert sidecar.stat().st_ino == inode
    assert child(alias) == "acquired"
    assert sidecar.stat().st_ino == inode


@pytest.mark.parametrize("value", [
    "sqlite://", "sqlite:///:memory:", "sqlite:///file:foo?mode=memory&uri=true",
    "sqlite:///foo?uri=true", "postgresql://localhost/db", "not-a-url",
])
def test_unsupported_urls(value):
    with pytest.raises(OwnershipError):
        acquire(value)


def test_errors_fail_closed(tmp_path, monkeypatch):
    with pytest.raises(OwnershipError):
        acquire(url(tmp_path / "missing" / "db"))
    db = tmp_path / "db"
    db.touch()
    link = tmp_path / "hardlink"
    os.link(db, link)
    with pytest.raises(OwnershipError):
        acquire(url(db))
    link.unlink()
    sidecar = tmp_path / "db.ownership.lock"
    sidecar.symlink_to(db)
    with pytest.raises(OwnershipError):
        acquire(url(db))
    sidecar.unlink()

    def fail(*args):
        raise OSError(5, "I/O error")

    monkeypatch.setattr("wgoctopus_orch.ownership.fcntl.flock", fail)
    with pytest.raises(OwnershipError):
        acquire(url(db))


def test_relative_default_and_absolute_paths_share_lock(tmp_path, monkeypatch):
    from wgoctopus_orch.config import database_url

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("WGOCTOPUS_DATABASE_URL", raising=False)
    db = tmp_path / "wgoctopus.db"
    db.touch()
    with acquire(database_url()) as owner:
        assert owner.sidecar == tmp_path / "wgoctopus.db.ownership.lock"
        with pytest.raises(OwnershipBusy):
            acquire(url(db))
    with pytest.raises(OwnershipError):
        acquire(url(tmp_path / "missing"))

def test_hardlinked_sidecar_fails_closed(tmp_path):
    db = tmp_path / "db"
    db.touch()
    sidecar = tmp_path / "db.ownership.lock"
    sidecar.touch()
    os.link(sidecar, tmp_path / "other-lock")
    with pytest.raises(OwnershipError):
        acquire(url(db))


@pytest.mark.parametrize("replace_database", [True, False])
def test_replacement_during_lock_fails_closed(tmp_path, monkeypatch, replace_database):
    import wgoctopus_orch.ownership as ownership

    db = tmp_path / "db"
    db.touch()
    sidecar = tmp_path / "db.ownership.lock"
    real_flock = ownership.fcntl.flock

    def replace_after_lock(fd, operation):
        real_flock(fd, operation)
        target = db if replace_database else sidecar
        target.rename(tmp_path / "old")
        target.touch()

    monkeypatch.setattr(ownership.fcntl, "flock", replace_after_lock)
    with pytest.raises(OwnershipError, match="changed during acquisition"):
        acquire(url(db))


def test_fork_child_cannot_own_or_keep_parent_lock(tmp_path):
    db = tmp_path / "fork.sqlite"
    db.touch()
    parent_done = tmp_path / "parent_done"
    child_done = tmp_path / "child_done"
    script = '''
import os
import sys
import time
from pathlib import Path
from wgoctopus_orch.ownership import acquire, OwnershipError

owner = acquire(sys.argv[1])
pid = os.fork()
if pid == 0:
    try:
        with owner:
            raise AssertionError("inherited owner was accepted")
    except OwnershipError:
        pass
    owner.release()
    print("child ready", flush=True)
    while not Path(sys.argv[3]).exists():
        time.sleep(0.01)
    os._exit(0)
while not Path(sys.argv[2]).exists():
    time.sleep(0.01)
os._exit(0)
'''
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
    parent = subprocess.Popen([sys.executable, "-c", script, url(db), str(parent_done),
                               str(child_done)], env=env, stdout=subprocess.PIPE, text=True)
    try:
        assert parent.stdout.readline().strip() == "child ready"
        with pytest.raises(OwnershipBusy):
            acquire(url(db))
        parent_done.touch()
        assert parent.wait(timeout=10) == 0
        with acquire(url(db)):
            pass
    finally:
        parent_done.touch()
        child_done.touch()
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=10)
        parent.stdout.close()
