import asyncio
import hashlib
import functools
import json
import os
import shlex
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import pytest

from wgoctopus_orch.provision import ProvisionError, SshExecutor
from wgoctopus_orch.provision_durable_result import (
    DurableResultError,
    create_remote_private_file,
)
import wgoctopus_orch.provision_durable_result as durable_result
from wgoctopus_orch.provision_legacy_recovery import reconcile


LAB_HOST = '192.168.2.36'


def _process_status(pid, expected_start, read_text):
    try:
        stat = read_text(f'/proc/{pid}/stat')
        end = stat.rfind(')')
        fields = stat[end + 2:].split() if end >= 0 else ()
        if len(fields) < 20:
            return 'unknown'
        return 'same' if fields[19] == expected_start else 'gone'
    except FileNotFoundError:
        return 'gone'
    except OSError:
        return 'unknown'


def _may_remove_remote_dir(process_status):
    return process_status == 'gone'


def _lab_key_dir():
    if os.environ.get('ISSUE20_LAB_ENABLE') != 'VM103':
        pytest.skip('set ISSUE20_LAB_ENABLE=VM103 for the isolated VM 103 lab only')
    required = ('ISSUE20_LAB_HOST', 'ISSUE20_LAB_PORT', 'ISSUE20_LAB_KEY_DIR',
                'ISSUE20_LAB_VM_ID')
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        pytest.fail(f'missing explicit lab identity settings: {", ".join(missing)}')
    if os.environ['ISSUE20_LAB_HOST'] != LAB_HOST or os.environ['ISSUE20_LAB_PORT'] != '22':
        pytest.fail('SSH lab target must be pinned VM 103 (192.168.2.36:22)')
    key_dir = Path(os.environ['ISSUE20_LAB_KEY_DIR'])
    known_hosts = key_dir / 'known_hosts'
    if not (key_dir / 'client_key').is_file() or not known_hosts.is_file() or not known_hosts.stat().st_size:
        pytest.fail('SSH lab requires a client key and non-empty pinned known_hosts')
    return key_dir


class BoundedExecutor(SshExecutor):
    async def run(self, cmd, *, timeout=10, **kwargs):
        return await asyncio.wait_for(
            super().run(cmd, timeout=min(timeout, 10), **kwargs), timeout=12
        )

    async def close(self):
        self.conn.close()
        waiter = asyncio.create_task(self.conn.wait_closed())
        try:
            done, _ = await asyncio.wait({waiter}, timeout=5)
            if not done:
                self.conn.abort()
                done, _ = await asyncio.wait({waiter}, timeout=2)
            if done:
                await waiter
        finally:
            if not waiter.done():
                waiter.cancel()
                try:
                    await asyncio.wait_for(waiter, timeout=1)
                except (asyncio.CancelledError, asyncio.TimeoutError):
                    pass


def _whole_test_deadline(seconds=90):
    def decorate(test):
        @functools.wraps(test)
        async def bounded(*args, **kwargs):
            return await asyncio.wait_for(test(*args, **kwargs), timeout=seconds)
        return bounded
    return decorate


async def _connect_lab():
    key_dir = _lab_key_dir()
    conn = await asyncio.wait_for(asyncssh.connect(
        LAB_HOST, port=22, username='root',
        client_keys=[str(key_dir / 'client_key')],
        known_hosts=str(key_dir / 'known_hosts'),
        config=None, agent_path=None, connect_timeout=5,
    ), timeout=7)
    executor = BoundedExecutor(conn)
    try:
        vm_id = (await executor.run('cat /etc/machine-id')).out.strip()
        if vm_id != os.environ['ISSUE20_LAB_VM_ID']:
            pytest.fail('connected SSH host machine-id does not match explicit VM 103 identity')
    except BaseException:
        await executor.close()
        raise
    return conn, executor
@pytest.mark.asyncio
@pytest.mark.parametrize('verify_error', [OSError('SSH read failed'), None])
async def test_connect_lab_closes_connection_when_machine_id_verification_fails(
        monkeypatch, verify_error):
    class Connection:
        closed = False
        def close(self):
            self.closed = True
        async def wait_closed(self):
            return None
        def abort(self):
            self.closed = True
    conn = Connection()
    monkeypatch.setattr('wgoctopus_orch.provision.asyncssh.connect',
                        lambda *args, **kwargs: asyncio.sleep(0, result=conn))
    async def fake_run(*args, **kwargs):
        if verify_error:
            raise verify_error
        return SimpleNamespace(out='wrong-id')
    monkeypatch.setattr('wgoctopus_orch.provision.SshExecutor.run', fake_run)
    monkeypatch.setattr(os, 'environ', {
        **os.environ, 'ISSUE20_LAB_ENABLE': 'VM103',
        'ISSUE20_LAB_HOST': LAB_HOST, 'ISSUE20_LAB_PORT': '22',
        'ISSUE20_LAB_KEY_DIR': '/tmp', 'ISSUE20_LAB_VM_ID': 'expected-id',
    })
    monkeypatch.setattr('pathlib.Path.is_file', lambda self: True)
    monkeypatch.setattr('pathlib.Path.stat',
                        lambda self, *args, **kwargs: SimpleNamespace(st_size=1))
    with pytest.raises((OSError, pytest.fail.Exception)):
        await _connect_lab()
    assert conn.closed


@pytest.mark.parametrize(('text', 'expected', 'status'), [
    (None, '17', 'gone'),
    (') S ' + ' '.join(['0'] * 18) + ' 17', '17', 'same'),
    (') S ' + ' '.join(['0'] * 18) + ' 18', '17', 'gone'),
    ('malformed', '17', 'unknown'),
])
def test_process_status_parser(text, expected, status):
    def read(_path):
        if text is None:
            raise FileNotFoundError
        return text

    assert _process_status(123, expected, read) == status
    assert _may_remove_remote_dir(status) is (status == 'gone')


@pytest.mark.parametrize('error', [PermissionError('denied'), OSError('read failed')])
def test_process_status_read_error_preserves_remote_directory(error):
    assert _process_status(123, '17', lambda _path: (_ for _ in ()).throw(error)) == 'unknown'
    assert not _may_remove_remote_dir('unknown')


@pytest.mark.asyncio
async def test_bounded_executor_close_cancels_stuck_waiter():
    class Connection:
        def __init__(self):
            self.closed = False
            self.aborted = False
            self.cancelled = False

        def close(self):
            self.closed = True

        def abort(self):
            self.aborted = True

        async def wait_closed(self):
            try:
                await asyncio.Future()
            except asyncio.CancelledError:
                self.cancelled = True
                raise

    connection = Connection()
    executor = BoundedExecutor(connection)
    await executor.close()
    assert connection.closed and connection.aborted and connection.cancelled


@pytest.mark.asyncio
@_whole_test_deadline()
async def test_ssh_missing_token_fails_closed():
    conn, executor = await _connect_lab()
    try:
        token_absent = (await executor.run(
            'test ! -e /etc/wgoctopus/token', check=False
        )).rc == 0
        if not token_absent:
            pytest.skip('VM 103 has a pre-existing token; missing-token case is not applicable')
        with pytest.raises(ProvisionError, match='cannot verify agent token'):
            await reconcile(SimpleNamespace(executor=executor, token='expected'), 'agent token', 'failed')
        assert (await executor.run('test ! -e /etc/wgoctopus/token', check=False)).rc == 0
    finally:
        await executor.close()


@pytest.mark.asyncio
@_whole_test_deadline()
async def test_ssh_token_matching_and_conflict(monkeypatch):
    conn, executor = await _connect_lab()
    try:
        created = await executor.run('mktemp -d /tmp/wgoctopus-issue20-test.XXXXXXXX')
        directory = created.out.strip()
        assert directory.startswith('/tmp/wgoctopus-issue20-test.')
        import shlex

        from wgoctopus_orch import provision_legacy_recovery

        path = shlex.quote(directory)
        monkeypatch.setattr(provision_legacy_recovery, 'AGENT_DIR', directory)
        ctx = SimpleNamespace(executor=executor, token='expected', log=lambda message: None)
        try:
            await executor.run(f'printf retained > {path}/bootstrap')
            await executor.run(f'echo wrong > {path}/token')
            with pytest.raises(ProvisionError, match='conflicting agent token'):
                await reconcile(ctx, 'agent token', 'failed')
            assert (await executor.run(f'cat {path}/token')).out == 'wrong\n'
            await executor.run(f'echo expected > {path}/token')
            assert await reconcile(ctx, 'agent token', 'ok') == 'skipped'
            assert (await executor.run(f'cat {path}/bootstrap')).out == 'retained'
        finally:
            await executor.run(f'rm -f {path}/token {path}/bootstrap && rmdir {path}')
    finally:
        await executor.close()


@pytest.mark.asyncio
async def test_remote_private_file_payload_uses_stdin():
    class CaptureExecutor:
        command = None
        stdin = None

        async def run(self, command, *, stdin=None, **kwargs):
            self.command, self.stdin = command, stdin
            return SimpleNamespace(out='{"created": true}')

    executor = CaptureExecutor()
    secret = b'private-payload-never-in-argv'
    assert await create_remote_private_file(
        executor, '/root/lab', '/root/lab/protocol', '/root/lab/target',
        'result.txt', secret, 'issue20-test-node'
    ) == {'created': True}
    assert secret.decode() not in executor.command
    assert secret not in executor.stdin
    assert b'content' in executor.stdin
    assert b'private-payload-never-in-argv' not in executor.command.encode()


@pytest.mark.asyncio
@_whole_test_deadline()
async def test_remote_private_file_uses_anchored_root_tree(monkeypatch):
    conn, executor = await _connect_lab()
    try:
        root = (await executor.run('mktemp -d /root/issue20-private-file.XXXXXXXX')).out.strip()
        protocol, target = root + '/protocol', root + '/target'
        reply_protocol = root + '/reply-protocol'
        crash_protocol = root + '/crash-protocol'
        try:
            await executor.run(f'mkdir -m 700 {protocol} {target} {reply_protocol} {crash_protocol}')
            payload = b'lab-only-large-payload-' + b'x' * (256 * 1024)
            result = await create_remote_private_file(
                executor, root, protocol, target, 'result.bin', payload, 'issue20-lab-node'
            )
            assert result == {'created': True}
            assert (await executor.run(f'test "$(stat -c %a {target}/result.bin)" = 600')).rc == 0
            assert (await executor.run(f'test "$(wc -c < {target}/result.bin)" = {len(payload)}')).rc == 0
            assert (await create_remote_private_file(
                executor, root, protocol, target, 'result.bin', payload, 'issue20-lab-node'
            )) == {'created': True}
            class LoseFirstReply:
                lost = False

                async def run(self, command, *, stdin=None, **kwargs):
                    result = await executor.run(command, stdin=stdin, **kwargs)
                    if not self.lost:
                        self.lost = True
                        raise OSError('simulated lost SSH reply')
                    return result

            lost_reply = LoseFirstReply()
            with pytest.raises(OSError, match='simulated lost SSH reply'):
                await create_remote_private_file(
                    lost_reply, root, reply_protocol, target, 'reply.bin', b'reply-payload', 'reply-node'
                )
            assert await create_remote_private_file(
                lost_reply, root, reply_protocol, target, 'reply.bin', b'reply-payload', 'reply-node'
            ) == {'created': True}
            crashed_content = b'interrupted-before-result'
            source_path = durable_result.Path
            source = source_path(durable_result.__file__).read_text()
            ready = crash_protocol + '/ready'
            control = crash_protocol + '/exit-now'
            original_mutate = (
                "            def mutate():\n"
                "                _create(target_fd, name, content)\n"
                "                return {'created': True}\n"
            )
            interrupted_mutate = (
                "            def mutate():\n"
                "                _create(target_fd, name, content)\n"
                f"                marker = {ready!r}\n"
                "                temp = marker + '.tmp'\n"
                "                fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)\n"
                "                stat = open('/proc/self/stat').read().split()\n"
                "                os.write(fd, f'{os.getpid()} {stat[21]}'.encode())\n"
                "                os.fsync(fd)\n"
                "                os.close(fd)\n"
                "                os.replace(temp, marker)\n"
                "                dfd = os.open(os.path.dirname(marker), os.O_RDONLY | os.O_DIRECTORY)\n"
                "                os.fsync(dfd)\n"
                "                os.close(dfd)\n"
                f"                deadline = time.monotonic() + 5\n"
                f"                while time.monotonic() < deadline and not os.path.exists({control!r}):\n"
                "                    time.sleep(0.1)\n"
                "                os._exit(137)\n"
            )
            assert source.count(original_mutate) == 1
            interrupted_source = 'import time\n' + source.replace(original_mutate, interrupted_mutate)
            monkeypatch.setattr(source_path, 'read_text', lambda self: interrupted_source)
            interrupted = asyncio.create_task(create_remote_private_file(
                executor, root, crash_protocol, target, 'crash.bin',
                crashed_content, 'crash-node'
            ))
            remote_exit_verified = False
            try:
                async with asyncio.timeout(30):
                    while True:
                        if (await executor.run(f'test -f {shlex.quote(ready)}', check=False)).rc == 0:
                            break
                        await asyncio.sleep(0.1)
                    pid, start_time = (await executor.run(
                        f'cat {shlex.quote(ready)}'
                    )).out.split()
                    await executor.run(f': > {shlex.quote(control)}')
                    with pytest.raises(ProvisionError, match='command failed'):
                        done, _ = await asyncio.wait({interrupted}, timeout=20)
                        assert interrupted in done, 'remote helper did not self-exit'
                        await interrupted
                    # Completion of the local SSH task does not prove the remote
                    # child exited; verify this exact PID incarnation independently.
                    async with asyncio.timeout(10):
                        while True:
                            # Missing PID or a different incarnation proves exit.
                            # Any unreadable/malformed proc state is inconclusive.
                            check = await executor.run(
                                "python3 -c " + shlex.quote(
                                    "import os,sys\n"
                                    "p,s=sys.argv[1:]\n"
                                    "try:\n"
                                    " x=open(f'/proc/{p}/stat').read()\n"
                                    " r=x.rfind(')')\n"
                                    " if r < 0: raise ValueError('bad stat')\n"
                                    " fields=x[r+2:].split()\n"
                                    " if len(fields) < 20: raise ValueError('short stat')\n"
                                    " print('same' if fields[19] == s else 'gone')\n"
                                    "except FileNotFoundError: print('gone')\n"
                                    "except Exception: print('unknown')"
                                ) + f" {shlex.quote(pid)} {shlex.quote(start_time)}",
                                check=False,
                            )
                            if check.rc == 0 and check.out.strip() == 'gone':
                                remote_exit_verified = True
                                break
                            if check.rc != 0 or check.out.strip() not in ('same', 'unknown'):
                                raise ProvisionError('cannot verify remote helper process state')
                            await asyncio.sleep(0.1)
            finally:
                if not interrupted.done():
                    done, _ = await asyncio.wait({interrupted}, timeout=20)
                    if interrupted not in done:
                        interrupted.cancel()
                        try:
                            await asyncio.wait_for(interrupted, timeout=1)
                        except (asyncio.CancelledError, asyncio.TimeoutError):
                            pass
                        pytest.fail('remote helper cleanup deadline expired; preserving lab directory')
                if interrupted.done() and not interrupted.cancelled():
                    try:
                        interrupted.result()
                    except ProvisionError:
                        pass
            monkeypatch.setattr(source_path, 'read_text', lambda self: source)
            with pytest.raises(ProvisionError, match='unresolved operation'):
                await create_remote_private_file(
                    executor, root, crash_protocol, target, 'crash.bin',
                    crashed_content, 'crash-node'
                )
            replay_marker = crash_protocol + '/replay-mutation-attempted'
            replay_mutate = (
                "            def mutate():\n"
                f"                open({replay_marker!r}, 'x').close()\n"
                "                _create(target_fd, name, content)\n"
                "                return {'created': True}\n"
            )
            replay_source = source.replace(original_mutate, replay_mutate)
            assert replay_source != source
            monkeypatch.setattr(source_path, 'read_text', lambda self: replay_source)
            with pytest.raises(ProvisionError, match='unresolved operation'):
                await create_remote_private_file(
                    executor, root, crash_protocol, target, 'crash.bin',
                    crashed_content, 'crash-node'
                )
            assert (await executor.run(
                f'test ! -e {shlex.quote(replay_marker)}', check=False
            )).rc == 0
            monkeypatch.setattr(source_path, 'read_text', lambda self: source)
            assert (await executor.run(f'test -f {target}/crash.bin && test -f {crash_protocol}/pending', check=False)).rc == 0
            assert (await executor.run(f'test ! -e {crash_protocol}/result', check=False)).rc == 0
            assert (await executor.run(f'test "$(cat {target}/crash.bin)" = "{crashed_content.decode()}"', check=False)).rc == 0
            await executor.run(f'mkdir -m 700 {root}/real-target')
            await executor.run(f'ln -s real-target {root}/linked-target')
            with pytest.raises((ProvisionError, DurableResultError)):
                await create_remote_private_file(
                    executor, root, protocol, root + '/linked-target', 'bad', b'x', 'issue20-lab-node'
                )
            assert (await executor.run(f'test ! -e {root}/real-target/bad', check=False)).rc == 0
            await executor.run(f'mkdir -m 700 {root}/parent {root}/parent/protocol {root}/parent/target')
            await executor.run(f'mv {root}/parent {root}/saved-parent; ln -s real-target {root}/parent')
            with pytest.raises((ProvisionError, DurableResultError)):
                await create_remote_private_file(
                    executor, root, root + '/parent/protocol', root + '/parent/target',
                    'swapped', b'x', 'issue20-lab-node'
                )
            assert (await executor.run(f'test ! -e {root}/real-target/swapped', check=False)).rc == 0
        finally:
            # SSH loss can strand any public helper invocation. Preserve this
            # unique root rather than infer safety from the local task state.
            pass
    finally:
        await executor.close()
