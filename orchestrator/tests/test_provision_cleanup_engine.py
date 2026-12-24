import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

from wgoctopus_orch.provision_cleanup_remote import _ENGINE_LOADER, build_operation_request


def test_bundled_operations():
    with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
        run_bundled_operations(Path(directory), simulate_owner=True)


@pytest.mark.skipif(os.getuid() != 0, reason='requires root-owned fixture ancestors')
def test_bundled_operations_root(tmp_path):
    run_bundled_operations(tmp_path, simulate_owner=False)


def run_bundled_operations(tmp_path, *, simulate_owner):
    target = tmp_path / 'authorized_keys'
    before, after = b'bootstrap\nmanagement\n', b'management\n'
    target.write_bytes(before)
    target.chmod(0o600)

    def digest(value):
        return hashlib.sha256(value).hexdigest()

    identity = {'intent_id': str(uuid.uuid4()),
                'context': {'account': {}, 'management_user': 'manager', 'policy': {}},
                'keys': [digest(b'bootstrap'), digest(b'management')],
                'pre': digest(before), 'post': digest(after)}
    request = dict(identity, intent_digest=digest(json.dumps(
        identity, sort_keys=True, separators=(',', ':')).encode()),
        preimage=base64.b64encode(before).decode(), postimage=base64.b64encode(after).decode(),
        connection={'ssh_connection': '127.0.0.1 1234 127.0.0.1 22',
                    'server_address': '127.0.0.1', 'server_port': '22'})
    loader = _ENGINE_LOADER.replace(
        "result=module.dispatch(envelope['request'])",
        "module._resolve=lambda context,connection: (" + repr(str(target)) + ',' +
        repr(str(tmp_path / 'state')) + ")\n result=module.dispatch(envelope['request'])")

    if simulate_owner:
        # Substitute ownership only in this isolated test subprocess.
        loader = loader.replace(
            "result=module.dispatch(envelope['request'])",
            "original_fstat=os.fstat\n"
            " def test_fstat(fd):\n"
            "  info=original_fstat(fd)\n"
            "  if info.st_uid==os.getuid():\n"
            "   values=list(info); values[4]=0; values[5]=0\n"
            f"   if os.readlink('/proc/self/fd/'+str(fd)) in {[str(p) for p in Path.home().parents]!r}: values[0] &= ~0o022\n"
            "   return os.stat_result(values)\n"
            "  return info\n"
            " os.fstat=test_fstat\n"
            " result=module.dispatch(envelope['request'])",
        )

    def run(operation):
        request['operation'] = operation
        result = subprocess.run([sys.executable, '-I', '-S', '-c', loader],
                                input=build_operation_request(request), capture_output=True,
                                env=dict(os.environ, SSH_CONNECTION=request['connection']['ssh_connection']),
                                timeout=10, check=False)
        return result.returncode, json.loads(result.stdout)

    assert run('status') == (0, {'status': 'unprepared'})
    assert run('prepare') == (0, {'status': 'prepared'})
    assert run('status') == (0, {'status': 'preimage'})
    assert run('confirm')[0] != 0
    assert target.read_bytes() == before
    assert run('apply') == (0, {'status': 'applied'})
    assert target.read_bytes() == after
    request['connection']['ssh_connection'] = '127.0.0.1 4567 127.0.0.1 22'
    assert run('apply') == (0, {'status': 'already_applied'})
    assert run('status') == (0, {'status': 'postimage'})
    assert run('confirm') == (0, {'status': 'already_applied'})
    old = request['intent_digest']
    request['intent_digest'] = '0' * 64
    assert run('apply')[0] != 0
    request['intent_digest'] = old
    assert run('unknown')[0] != 0
    assert run('rollback') == (0, {'status': 'restored'})
    target.write_bytes(b'drift')
    assert run('apply')[0] != 0
    assert target.read_bytes() == b'drift'
