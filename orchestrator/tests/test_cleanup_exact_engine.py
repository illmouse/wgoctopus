import base64
import hashlib
import os
import uuid

import asyncssh
import pytest

from wgoctopus_orch import provision_cleanup_core as core
from wgoctopus_orch import provision_cleanup_engine as engine


@pytest.mark.parametrize('existing_journal', [False, True])
def test_exact_engine_without_journal(tmp_path, monkeypatch, existing_journal):
    target = tmp_path / 'authorized_keys'
    keys = [asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip() for _ in range(3)]
    before = b'\n'.join(keys) + b'\n'
    after = b'\n'.join(keys[1:]) + b'\n'
    target.write_bytes(before)
    target.chmod(0o600)
    # Exercise real file operations but adapt root ownership checks for this test user.
    original_check = core._check
    def check(fd, directory=False):
        info = os.fstat(fd)
        if info.st_uid == os.getuid() or os.readlink('/proc/self/fd/' + str(fd)) == '/tmp':
            return info
        return original_check(fd, directory)
    monkeypatch.setattr(core, '_check', check)
    state = tmp_path / 'old-journal'
    if existing_journal:
        state.write_bytes(b'old journal bytes')
    monkeypatch.setattr(engine, '_resolve', lambda *args: (str(target), str(state)))
    connection = {'ssh_connection': 'test', 'server_address': '127.0.0.1', 'server_port': '22'}
    monkeypatch.setenv('SSH_CONNECTION', 'test')
    digest = lambda data: hashlib.sha256(data).hexdigest()
    identity = {'intent_id': str(uuid.uuid4()), 'context': {'account': {}, 'management_user': 'm', 'policy': {}},
                'keys': [digest(b' '.join(k.split()[:2])) for k in keys[:2]],
                'pre': digest(before), 'post': digest(after)}
    request = dict(identity, operation='apply_exact', connection=connection,
                   preimage=base64.b64encode(before).decode(), postimage=base64.b64encode(after).decode(),
                   intent_digest=digest(engine._canonical(identity)))
    assert engine.dispatch(request) == {'status': 'applied'}
    assert target.read_bytes() == after
    assert engine.dispatch(request) == {'status': 'already_applied'}
    if existing_journal:
        assert state.read_bytes() == b'old journal bytes'
    else:
        assert not state.exists()
    target.write_bytes(b'drift')
    with pytest.raises(core.CleanupRefused):
        engine.dispatch(request)
    assert target.read_bytes() == b'drift'
    with pytest.raises(core.CleanupRefused):
        core._apply_exact(str(target), identity['keys'], before + keys[0] + b'\n', after)


@pytest.mark.parametrize("kind", ["truncated", "trailing", "wrong_type", "options", "ambiguous", "duplicate", "false_post"])
def test_exact_refuses_invalid_images(tmp_path, kind):
    target = tmp_path / "authorized_keys"
    key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().strip()
    other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().strip()
    typ, encoded = other.split()
    blob = base64.b64decode(encoded)
    bad = {"truncated": typ + b" " + base64.b64encode(blob[:-1]), "trailing": typ + b" " + base64.b64encode(blob + b"extra"), "wrong_type": b"ssh-rsa " + encoded, "options": b"no-pty " + other, "ambiguous": other + b" " + key, "duplicate": key, "false_post": other}[kind]
    before = key + b"\n" + bad + b"\n"
    after = b"" if kind == "false_post" else bad + b"\n"
    target.write_bytes(before)
    identities = [hashlib.sha256(key).hexdigest(), hashlib.sha256(other).hexdigest()]
    with pytest.raises(core.CleanupRefused):
        core._apply_exact(str(target), identities, before, after)
    assert target.read_bytes() == before


def test_exact_missing_keygen_fails_closed(tmp_path, monkeypatch):
    key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip()
    target = tmp_path / 'authorized_keys'
    before = key + bytes([10])
    target.write_bytes(before)
    def missing(*args, **kwargs):
        raise FileNotFoundError('ssh-keygen')
    monkeypatch.setattr(core.subprocess, 'run', missing)
    with pytest.raises(core.CleanupRefused):
        core._apply_exact(str(target), [hashlib.sha256(key).hexdigest()], before, b'')
    assert target.read_bytes() == before


def test_real_isolated_bundle_exact(tmp_path):
    import json
    import subprocess
    import sys
    from wgoctopus_orch import provision_cleanup_remote as remote

    keys = [asyncssh.generate_private_key('ssh-ed25519').export_public_key().strip() for _ in range(2)]
    before = keys[0] + bytes([10]) + keys[1] + bytes([10])
    after = keys[1] + bytes([10])
    target = tmp_path / 'authorized_keys'
    target.write_bytes(before)
    journal = tmp_path / 'journal'
    journal.write_bytes(b'preserved journal')
    digest = lambda data: hashlib.sha256(data).hexdigest()
    identity = {'intent_id': str(uuid.uuid4()), 'context': {'account': {}, 'management_user': 'm', 'policy': {}},
                'keys': [digest(key) for key in keys], 'pre': digest(before), 'post': digest(after)}
    request = dict(identity, operation='apply_exact',
                   connection={'ssh_connection': 'test', 'server_address': '127.0.0.1', 'server_port': '22'},
                   preimage=base64.b64encode(before).decode(), postimage=base64.b64encode(after).decode(),
                   intent_digest=digest(engine._canonical(identity)))
    # Keep the real loader and dispatch; replace only binding and root ownership for an unprivileged fixture.
    injection = "core=sys.modules['cleanup_bundle.provision_cleanup_core']; module._resolve=lambda *args: (%r, %r); core._check=lambda fd, directory=False: os.fstat(fd)\n result=module.dispatch(envelope['request'])" % (str(target), str(journal))
    loader = remote._ENGINE_LOADER.replace("result=module.dispatch(envelope['request'])", injection)
    def run(req):
        return subprocess.run([sys.executable, '-I', '-S', '-c', loader],
                              input=remote.build_operation_request(req), capture_output=True,
                              env={**os.environ, 'SSH_CONNECTION': 'test'}, timeout=20)
    first = run(request)
    assert first.returncode == 0, (first.stdout, first.stderr)
    assert json.loads(first.stdout) == {'status': 'applied'}
    second = run(request)
    assert second.returncode == 0 and json.loads(second.stdout) == {'status': 'already_applied'}
    assert target.read_bytes() == after and journal.read_bytes() == b'preserved journal'
    damaged = dict(request, preimage=base64.b64encode(before + b'x').decode())
    assert run(damaged).returncode != 0
    assert target.read_bytes() == after and journal.read_bytes() == b'preserved journal'
    bad_key = keys[1][:-4]
    bad_before = keys[0] + bytes([10]) + bad_key + bytes([10])
    bad_after = bad_key + bytes([10])
    bad_identity = dict(identity, pre=digest(bad_before), post=digest(bad_after))
    bad_request = dict(request, **bad_identity, preimage=base64.b64encode(bad_before).decode(),
                       postimage=base64.b64encode(bad_after).decode(),
                       intent_digest=digest(engine._canonical(bad_identity)))
    target.write_bytes(bad_before)
    assert run(bad_request).returncode != 0
    assert target.read_bytes() == bad_before and journal.read_bytes() == b'preserved journal'
