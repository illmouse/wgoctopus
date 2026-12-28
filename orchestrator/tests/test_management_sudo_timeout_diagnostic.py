import asyncio
from types import SimpleNamespace

import pytest

from wgoctopus_orch.provision import ProvisionError, SshExecutor
from wgoctopus_orch.provision_steps import mgmt_user
from wgoctopus_orch.remote_lock import remote_operation_lock


class Process:
    def __init__(self, *, result=None, ready=None, timeout=False):
        self.result = result
        self.timeout = timeout
        self.closed = False
        self.stdout = SimpleNamespace(readline=self._readline)
        self.ready = ready

    async def _readline(self):
        return self.ready

    async def wait(self):
        if self.timeout:
            raise TimeoutError()
        return self.result

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


class Connection:
    def __init__(self, *, lock_ready=b'wgoctopus-lock-ready\n'):
        self.commands = []
        self.processes = []
        self.lock_ready = lock_ready

    async def create_process(self, command, encoding=None):
        self.commands.append(command)
        if 'flock -x' in command:
            process = Process(ready=self.lock_ready)
        elif command == 'command -v sudo >/dev/null':
            process = Process(result=SimpleNamespace(exit_status=1, stdout=b'', stderr=b''))
        elif 'apt-get install' in command:
            process = Process(timeout=True)
        else:
            pytest.fail(f'unexpected command: {command}')
        self.processes.append(process)
        return process


def test_sudo_install_timeout_reports_unknown_remote_outcome(monkeypatch):
    conn = Connection()
    executor = SshExecutor(conn, use_sudo=False)
    ctx = SimpleNamespace(executor=executor, extra={'distro': 'debian',
                          'pending_candidate': ('private', 'public')},
                          options={}, secrets=[], node=SimpleNamespace(agent_port=1234),
                          log=lambda message: None)

    async def install(*args):
        pytest.fail('account installation must not run')

    monkeypatch.setattr('wgoctopus_orch.provision_steps._install_user', install)

    async def run():
        async with remote_operation_lock(conn, use_sudo=False):
            with pytest.raises(ProvisionError) as caught:
                await mgmt_user(ctx)
            message = str(caught.value).lower()
            assert 'sudo' in message and 'timed out' in message
            assert 'outcome' in message and 'unknown' in message
            assert 'retry' in message and 'running' in message
            assert isinstance(caught.value.__cause__, TimeoutError)

    asyncio.run(run())
    assert len(conn.commands) == 3
    assert conn.processes[2].closed
    assert conn.processes[0].closed


def test_sudo_based_lock_failure_precedes_prerequisite():
    conn = Connection(lock_ready=b'')

    async def run():
        with pytest.raises(RuntimeError, match='lock could not be acquired'):
            async with remote_operation_lock(conn, use_sudo=True):
                pytest.fail('prerequisite must not run without the lock')

    asyncio.run(run())
    assert len(conn.commands) == 1
    assert conn.commands[0].startswith('sudo -n flock -x ')
    assert conn.processes[0].closed
