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
    state, _home, target, journal, record, key, _ = account_tree
    before = (journal.read_bytes(), target.read_bytes(), sorted(os.listdir(state)))
    for name in ('mkdir', 'fsync', 'unlink', 'replace'):
        monkeypatch.setattr(os, name, lambda *a, **k: pytest.fail('unexpected mutation'))
    assert verify.verify_account('manager', key, state) == record
    assert (journal.read_bytes(), target.read_bytes(), sorted(os.listdir(state))) == before


@pytest.mark.parametrize('field,value', [('phase', 'pending'), ('phase', 'committed'),
                                         ('uid', 1236), ('gid', 1236), ('home', '/other'),
                                         ('fingerprint', 'bad')])
def test_rejects_journal_mismatch(account_tree, field, value):
    state, _, _, journal, record, key, _ = account_tree
    record[field] = value
    journal.write_text(json.dumps(record))
    with pytest.raises(ValueError):
        verify.verify_account('manager', key, state)


def test_rejects_modified_restrictions(account_tree):
    state, _, target, _, _, key, _ = account_tree
    target.write_bytes(key.replace(b'restrict,', b''))
    with pytest.raises(ValueError, match='authorized keys mismatch'):
        verify.verify_account('manager', key, state)


@pytest.mark.parametrize('which', ['journal', 'key', 'ssh'])
def test_rejects_unsafe_permissions(account_tree, which):
    state, home, target, journal, _, key, _ = account_tree
    {'journal': journal, 'key': target, 'ssh': home / '.ssh'}[which].chmod(0o777)
    with pytest.raises(ValueError):
        verify.verify_account('manager', key, state)


def test_rejects_key_symlink(account_tree):
    state, _, target, _, _, key, _ = account_tree
    target.unlink()
    target.symlink_to('/etc/passwd')
    with pytest.raises(OSError):
        verify.verify_account('manager', key, state)


def test_missing_state_is_not_created(tmp_path):
    state = tmp_path / 'missing'
    with pytest.raises((OSError, PermissionError)):
        verify.verify_account('manager', b'key', state)
    assert not state.exists()
