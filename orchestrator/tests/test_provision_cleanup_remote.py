import asyncio
import base64
import hashlib
import json
import os
import subprocess
import sys
import uuid
from dataclasses import replace
from types import SimpleNamespace

import asyncssh
import pytest

from wgoctopus_orch.provision_cleanup_remote import _LOADER, build_request


def run_loader(data):
    return subprocess.run([sys.executable, '-I', '-S', '-c', _LOADER],
                          input=data, capture_output=True, timeout=10, check=False)


def test_bundle_refuses_tampering():
    request = json.loads(build_request('manager', '127.0.0.1', 22))
    request['digest'] = '0' * 64
    result = run_loader(json.dumps(request).encode())
    assert result.returncode != 0
    assert json.loads(result.stdout) == {'error': 'inspection refused'}


def test_bundle_refuses_unsupported_operation():
    request = json.loads(build_request('manager', '127.0.0.1', 22))
    request['request']['operation'] = 'apply'
    result = run_loader(json.dumps(request).encode())
    assert result.returncode != 0
    assert json.loads(result.stdout) == {'error': 'inspection refused'}


def test_bundle_refuses_oversized_input():
    result = run_loader(b'x' * 128001)
    assert result.returncode != 0
    assert len(result.stdout) < 8192


class Stream:
    def __init__(self, content=b''):
        self.content = content
        self.read_bytes = 0
        self.written = bytearray()

    async def read(self, size):
        chunk, self.content = self.content[:size], self.content[size:]
        self.read_bytes += len(chunk)
        return chunk

    def write(self, data):
        self.written.extend(data)

    async def drain(self):
        pass

    def write_eof(self):
        pass


class Process:
    def __init__(self, output, *, wait_forever=False):
        self.stdout, self.stderr, self.stdin = Stream(output), Stream(), Stream()
        self.wait_forever = wait_forever
        self.exit_status = 0
        self.closed = self.terminated = False

    async def wait(self):
        raise AssertionError('wait collects output')

    async def wait_closed(self):
        if self.wait_forever:
            await asyncio.Event().wait()

    def close(self):
        self.closed = True

    def terminate(self):
        self.terminated = True


class Connection:
    def __init__(self, process):
        self.process = process
        self.calls = []
        self.closed = False

    def close(self):
        self.closed = True

    async def create_process(self, command, **kwargs):
        self.calls.append((command, kwargs))
        return self.process


def make_plan():
    from wgoctopus_orch.provision_bootstrap_cleanup import key_identity
    from wgoctopus_orch.provision_cleanup_remote import CleanupPlan

    bootstrap, management = [asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode()
                             for _ in range(2)]
    before, after = (bootstrap + management).encode(), management.encode()
    digest = lambda value: hashlib.sha256(value).hexdigest()
    keys = [digest(b' '.join(key_identity(key))) for key in (bootstrap, management)]
    identity = {'intent_id': str(uuid.uuid4()), 'context': {'account': {},
                'management_user': 'manager', 'policy': {}}, 'keys': keys,
                'pre': digest(before), 'post': digest(after)}
    intent_digest = digest(json.dumps(identity, sort_keys=True, separators=(',', ':')).encode())
    return CleanupPlan(identity['intent_id'], intent_digest, identity['context'], before, after,
                       identity['pre'], identity['post'], tuple(keys), bootstrap, management)


@pytest.mark.asyncio
@pytest.mark.parametrize(('operation', 'result'), [('prepare', 'prepared'), ('apply', 'applied'),
                         ('status', 'preimage'), ('rollback', 'restored')])
async def test_engine_operation_stream(operation, result):
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    process = Process(json.dumps({'status': result}).encode())
    conn = Connection(process)
    client = SshCleanupClient(SimpleNamespace(conn=conn, use_sudo=True))
    assert await getattr(client, operation)(make_plan()) == result
    command, options = conn.calls[0]
    assert 'sudo -n env SSH_CONNECTION="$SSH_CONNECTION"' in command
    assert options == {'encoding': None, 'window': 8193, 'max_pktsize': 8193}
    envelope = json.loads(process.stdin.written)
    assert envelope['request']['operation'] == operation
    assert envelope['request']['connection'] is None
    assert 'provision_cleanup_engine' in json.loads(__import__('base64').b64decode(envelope['sources']))
    assert process.closed and not process.terminated


@pytest.mark.asyncio
async def test_overflow_stops_reading_and_terminates():
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    process = Process(b'x' * 100000)
    client = SshCleanupClient(SimpleNamespace(conn=Connection(process), use_sudo=False))
    with pytest.raises(ExceptionGroup):
        await client.prepare(make_plan())
    assert process.stdout.read_bytes == 8193
    assert process.closed and process.terminated


@pytest.mark.asyncio
async def test_timeout_does_not_retry_or_rollback():
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    process = Process(b'', wait_forever=True)
    conn = Connection(process)
    client = SshCleanupClient(SimpleNamespace(conn=conn, use_sudo=False), timeout=0.01)
    with pytest.raises(TimeoutError):
        await client.apply(make_plan())
    assert len(conn.calls) == 1
    assert process.closed and process.terminated


@pytest.mark.asyncio
@pytest.mark.parametrize('disconnect', [True, False])
async def test_interrupted_exchange_cleans_up_without_closing_connection(disconnect):
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    started = asyncio.Event()
    both_started = asyncio.Event()
    readers = []
    stopped = []

    class BlockingStream(Stream):
        async def read(self, size):
            readers.append(self)
            started.set()
            if len(readers) == 2:
                both_started.set()
            try:
                await asyncio.Event().wait()
            finally:
                stopped.append(self)

    class DisconnectedStream(Stream):
        async def read(self, size):
            await started.wait()
            raise ConnectionError('disconnected')

    process = Process(b'', wait_forever=True)
    process.stdout = BlockingStream()
    process.stderr = DisconnectedStream() if disconnect else BlockingStream()
    conn = Connection(process)
    client = SshCleanupClient(SimpleNamespace(conn=conn, use_sudo=False))
    task = asyncio.create_task(client._invoke({'operation': 'inspect'}))
    await started.wait()
    if disconnect:
        with pytest.raises(ExceptionGroup):
            await task
    else:
        await both_started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert process.stdout in stopped
    if not disconnect:
        assert process.stderr in stopped
    assert process.terminated and process.closed
    assert not conn.closed


@pytest.mark.asyncio
async def test_changed_plan_refused_before_transport():
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    conn = Connection(Process(b''))
    client = SshCleanupClient(SimpleNamespace(conn=conn, use_sudo=False))
    with pytest.raises(ValueError):
        await client.prepare(replace(make_plan(), postimage=b'untrusted'))
    assert not conn.calls


@pytest.mark.asyncio
@pytest.mark.parametrize('mode', ['stdout', 'stderr', 'timeout', 'cancel', 'success', 'nonzero'])
@pytest.mark.parametrize('operation', ['inspect', 'read_preimage'])
async def test_real_asyncssh_bounded_exchange(mode, operation, monkeypatch):
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    started = asyncio.Event()
    ended = asyncio.Event()
    processes = []
    original = asyncssh.SSHClientConnection.create_process

    async def create_process(conn, *args, **kwargs):
        process = await original(conn, *args, **kwargs)
        processes.append(process)
        return process

    async def forbidden(*args, **kwargs):
        raise AssertionError('collector called')

    monkeypatch.setattr(asyncssh.SSHClientConnection, 'create_process', create_process)
    monkeypatch.setattr(asyncssh.SSHClientProcess, 'wait', forbidden)
    monkeypatch.setattr(asyncssh.SSHClientProcess, 'communicate', forbidden)

    async def handler(process):
        try:
            await process.stdin.read()
            started.set()
            if mode in ('stdout', 'stderr'):
                stream = process.stdout if mode == 'stdout' else process.stderr
                stream.write(b'x' * (4 * 1024 * 1024))
                await stream.drain()
            elif mode in ('timeout', 'cancel'):
                await process.channel.wait_closed()
            else:
                response = preimage_response(b'secret' * 8000) if operation == 'read_preimage' else {}
                process.stdout.write(json.dumps(response).encode())
                process.exit(1 if mode == 'nonzero' else 0)
        finally:
            ended.set()

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username):
            return False

    server = await asyncssh.create_server(
        Server, '127.0.0.1', 0, server_host_keys=[asyncssh.generate_private_key('ssh-ed25519')],
        process_factory=handler, encoding=None)
    try:
        async with asyncssh.connect('127.0.0.1', port=server.get_port(),
                                    username='test', known_hosts=None) as conn:
            client = SshCleanupClient(SimpleNamespace(conn=conn, use_sudo=False), timeout=0.2)
            task = asyncio.create_task(client.read_preimage('manager') if operation == 'read_preimage'
                                       else client._invoke({'operation': 'inspect'}))
            await asyncio.wait_for(started.wait(), 2)
            if mode == 'cancel':
                task.cancel()
            if mode in ('stdout', 'stderr'):
                with pytest.raises(ExceptionGroup) as exc:
                    await task
                assert any(isinstance(error, ValueError) and 'too large' in str(error)
                           for error in exc.value.exceptions)
            elif mode == 'timeout':
                with pytest.raises(TimeoutError):
                    await task
            elif mode == 'cancel':
                with pytest.raises(asyncio.CancelledError):
                    await task
            elif mode == 'nonzero':
                with pytest.raises(ValueError, match='refused'):
                    await task
            else:
                result = await task
                if operation == 'read_preimage':
                    assert result.preimage == b'secret' * 8000
                else:
                    assert result == {}
            assert not conn.is_closed()
            await asyncio.wait_for(processes[0].wait_closed(), 2)
            await asyncio.wait_for(ended.wait(), 2)
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize('mode', ['success', 'changed', 'denied', 'oversize'])
def test_bundled_preimage_guard(mode):
    from wgoctopus_orch.provision_cleanup_remote import _CAPTURE_LOADER, build_operation_request

    envelope = json.loads(build_operation_request({'operation': 'read_preimage', 'management_user': 'manager'}))
    sources = json.loads(base64.b64decode(envelope['sources']))
    content = b'key'
    response = preimage_response(content)
    if mode == 'changed':
        response['context']['inspection']['inode'] = 3
    sources['provision_cleanup_binding'] = (
        'def bind(*args, **kwargs):\n'
        + (" raise ValueError('denied')\n" if mode == 'denied' else f' return {response!r}\n'))
    sources['provision_cleanup_core'] = (
        'from contextlib import contextmanager\n'
        'from types import SimpleNamespace\n'
        '@contextmanager\n'
        'def _target(path):\n'
        " assert path == '/root/.ssh/authorized_keys'\n"
        + (" raise ValueError('oversize')\n yield\n" if mode == 'oversize' else
           " yield None, None, SimpleNamespace(st_dev=1, st_ino=2), b'key'\n"))
    payload = json.dumps(sources, sort_keys=True, separators=(',', ':')).encode()
    envelope['sources'] = base64.b64encode(payload).decode()
    envelope['digest'] = hashlib.sha256(payload).hexdigest()
    env = dict(os.environ, SSH_CONNECTION='127.0.0.1 1234 127.0.0.1 22')
    result = subprocess.run([sys.executable, '-I', '-S', '-c', _CAPTURE_LOADER],
                            input=json.dumps(envelope).encode(), capture_output=True,
                            env=env, timeout=10, check=False)
    if mode == 'success':
        assert result.returncode == 0
        assert json.loads(result.stdout)['preimage'] == 'a2V5'
    else:
        assert result.returncode != 0
        assert json.loads(result.stdout) == {'error': 'operation refused'}


def preimage_response(content):
    path = '/root/.ssh/authorized_keys'
    context = {'account': {'name': 'root', 'uid': 0, 'gid': 0, 'home': '/root'},
               'management_user': 'manager',
               'connection': {'client': '127.0.0.1', 'client_port': 1234,
                              'server': '127.0.0.1', 'server_port': 22},
               'policy': {'usedns': 'no', 'authorizedkeyscommand': 'none',
                          'authorizedkeysfile': ['.ssh/authorized_keys']},
               'inspection': {'path': path, 'device': 1, 'inode': 2, 'size': len(content),
                              'sha256': hashlib.sha256(content).hexdigest()}}
    digest = hashlib.sha256(json.dumps(context, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'path': path, 'context': context, 'digest': digest,
            'preimage': base64.b64encode(content).decode()}


@pytest.mark.asyncio
async def test_read_preimage_fake_transport():
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    content = b'secret' * 8000
    process = Process(json.dumps(preimage_response(content)).encode())
    conn = Connection(process)
    result = await SshCleanupClient(SimpleNamespace(conn=conn, use_sudo=False)).read_preimage('manager')
    assert result.preimage == content and 'secret' not in repr(result)
    assert conn.calls[0][1] == {'encoding': None, 'window': 72001, 'max_pktsize': 72001}
    assert json.loads(process.stdin.written)['request'] == {'operation': 'read_preimage', 'management_user': 'manager'}


@pytest.mark.asyncio
@pytest.mark.parametrize('bad', ['schema', 'context', 'digest', 'hash', 'base64', 'noncanonical', 'size'])
async def test_read_preimage_rejects_invalid_response(bad):
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    response = preimage_response(b'a')
    if bad == 'schema':
        response['extra'] = 1
    elif bad == 'context':
        response['context']['account']['uid'] = 1
    elif bad == 'digest':
        response['digest'] = '0' * 64
    elif bad == 'hash':
        response['context']['inspection']['sha256'] = '0' * 64
    elif bad == 'base64':
        response['preimage'] = '!secret'
    elif bad == 'noncanonical':
        response['preimage'] = 'YR=='
    else:
        response['context']['inspection']['size'] = 2
    if bad in ('context', 'hash', 'size'):
        response['digest'] = hashlib.sha256(json.dumps(response['context'], sort_keys=True,
                                            separators=(',', ':')).encode()).hexdigest()
    process = Process(json.dumps(response).encode())
    with pytest.raises(ValueError, match='invalid preimage response') as exc:
        await SshCleanupClient(SimpleNamespace(conn=Connection(process), use_sudo=False)).read_preimage('manager')
    assert 'secret' not in str(exc.value)


@pytest.mark.asyncio
@pytest.mark.parametrize('stream', ['stdout', 'stderr'])
async def test_read_preimage_overflow(stream):
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    process = Process(b'')
    setattr(process, stream, Stream(b'x' * 100000))
    with pytest.raises(ExceptionGroup):
        await SshCleanupClient(SimpleNamespace(conn=Connection(process), use_sudo=False)).read_preimage('manager')
    assert getattr(process, stream).read_bytes == (72001 if stream == 'stdout' else 8193)
    assert process.closed and process.terminated


@pytest.mark.asyncio
async def test_stalled_stdin_drain_is_timed_out():
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    process = Process(b'', wait_forever=True)

    async def stalled_drain():
        await asyncio.Event().wait()

    process.stdin.drain = stalled_drain
    conn = Connection(process)
    client = SshCleanupClient(SimpleNamespace(conn=conn, use_sudo=False), timeout=0.01)
    with pytest.raises(TimeoutError):
        await client._invoke({'operation': 'inspect'})
    assert process.terminated and process.closed and not conn.closed
