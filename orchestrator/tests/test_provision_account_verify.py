import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from wgoctopus_orch import provision_account_verify as verify
from wgoctopus_orch.provision_steps import restricted_authorized_keys


@pytest.fixture
def account_tree(tmp_path, monkeypatch):
    state = tmp_path / 'state'
    state.mkdir(mode=0o700)
    home = tmp_path / 'home'
    home.mkdir(mode=0o700)
    ssh = home / '.ssh'
    ssh.mkdir(mode=0o700)
    key = restricted_authorized_keys('ssh-ed25519 AAAA', 51820).encode()
    key = key.rstrip(b'\n') + b'\n'
    target = ssh / 'authorized_keys'
    target.write_bytes(key)
    target.chmod(0o600)
    record = {'version': 1, 'name': 'manager', 'home': str(home), 'uid': 1234,
              'gid': 1235, 'fingerprint': hashlib.sha256(key).hexdigest(), 'phase': 'handoff'}
    journal = state / 'manager.json'
    journal.write_text(json.dumps(record))
    journal.chmod(0o600)
    account = SimpleNamespace(pw_name='manager', pw_uid=1234, pw_gid=1235, pw_dir=str(home))
    monkeypatch.setattr(verify.pwd, 'getpwnam', lambda _: account)
    monkeypatch.setattr(verify.pwd, 'getpwuid', lambda _: account)
    original_fstat = os.fstat

    def fake_fstat(fd):
        info = original_fstat(fd)
        path = os.readlink(f'/proc/self/fd/{fd}')
        values = list(info)
        values[4] = 0
        if path == '/tmp':
            values[0] &= ~0o022
        if path in (str(home), str(ssh), str(target)):
            values[4:6] = [1234, 1235]
        return os.stat_result(values)

    monkeypatch.setattr(os, 'fstat', fake_fstat)
    return state, home, target, journal, record, key, account


def test_verify_read_only(account_tree, monkeypatch):
    state, home, target, journal, record, key, _ = account_tree
    before = (journal.read_bytes(), target.read_bytes(), sorted(os.listdir(state)))
    for name in ('mkdir', 'fsync', 'unlink', 'replace'):
        monkeypatch.setattr(os, name, lambda *a, **k: pytest.fail('unexpected mutation'))
    assert verify.verify_account('manager', key, state) == {k: record[k] for k in ('name', 'home', 'uid', 'gid')}
    assert (journal.read_bytes(), target.read_bytes(), sorted(os.listdir(state))) == before


def test_rejects_modified_restrictions(account_tree):
    state, _, target, _, _, key, _ = account_tree
    target.write_bytes(key.replace(b'restrict,', b''))
    with pytest.raises(ValueError, match='authorized keys mismatch'):
        verify.verify_account('manager', key, state)


@pytest.mark.parametrize('which', ['home', 'key', 'ssh'])
def test_rejects_unsafe_permissions(account_tree, which):
    state, home, target, journal, _, key, _ = account_tree
    {'home': home, 'key': target, 'ssh': home / '.ssh'}[which].chmod(0o777)
    with pytest.raises(ValueError):
        verify.verify_account('manager', key, state)


def test_rejects_key_symlink(account_tree):
    state, _, target, _, _, key, _ = account_tree
    target.unlink()
    target.symlink_to('/etc/passwd')
    with pytest.raises(OSError):
        verify.verify_account('manager', key, state)


def test_missing_state_is_not_created(tmp_path, account_tree):
    state = tmp_path / 'missing'
    assert verify.verify_account('manager', account_tree[5], state)['name'] == 'manager'
    assert not state.exists()


def test_journal_ignored(account_tree):
    state, _, target, journal, _, key, _ = account_tree
    journal.write_text("invalid")
    journal.chmod(0o777)
    before = journal.read_bytes(), target.read_bytes()
    assert verify.verify_account("manager", key, state)["name"] == "manager"
    assert (journal.read_bytes(), target.read_bytes()) == before


def test_extra_key_allowed(account_tree):
    state, _, target, _, _, key, _ = account_tree
    target.write_bytes(key + b"ssh-ed25519 OTHER\n")
    assert verify.verify_account("manager", key, state)["name"] == "manager"


def test_identity_mismatch(account_tree, monkeypatch):
    monkeypatch.setattr(verify.pwd, "getpwuid", lambda _: None)
    with pytest.raises(ValueError, match="account identity mismatch"):
        verify.verify_account("manager", account_tree[5])


def test_empty_expected_key(account_tree):
    with pytest.raises(ValueError, match="invalid restricted key"):
        verify.verify_account("manager", b"\n")


def test_missing_account(account_tree, monkeypatch):
    def missing(_):
        raise KeyError('secret')
    monkeypatch.setattr(verify.pwd, 'getpwnam', missing)
    with pytest.raises(ValueError, match='account identity not found'):
        verify.verify_account('manager', account_tree[5])


@pytest.mark.parametrize('missing', ['ssh', 'key'])
def test_missing_key(account_tree, missing):
    _, home, target, _, _, key, _ = account_tree
    target.unlink()
    if missing == 'ssh':
        (home / '.ssh').rmdir()
    with pytest.raises(ValueError, match='authorized keys missing'):
        verify.verify_account('manager', key)
