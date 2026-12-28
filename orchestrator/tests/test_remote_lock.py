import asyncio

import pytest

from wgoctopus_orch import remote_lock


class LocalProcess:
    def __init__(self, process):
        self.process = process
        self.stdout = process.stdout

    def close(self):
        self.process.stdin.close()

    async def wait_closed(self):
        await self.process.wait()


class LocalConnection:
    async def create_process(self, command, *, encoding):
        assert encoding is None
        process = await asyncio.create_subprocess_shell(
            command, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        return LocalProcess(process)


def test_remote_lock_serializes_and_releases(tmp_path, monkeypatch):
    monkeypatch.setattr(
        remote_lock, "_COMMAND",
        f"flock -x {tmp_path / 'lock'} sh -c 'printf \"wgoctopus-lock-ready\\n\"; cat >/dev/null'",
    )

    async def scenario():
        conn = LocalConnection()
        entered = asyncio.Event()

        async def contender():
            async with remote_lock.remote_operation_lock(conn, use_sudo=False):
                entered.set()

        async with remote_lock.remote_operation_lock(conn, use_sudo=False):
            task = asyncio.create_task(contender())
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(entered.wait(), 0.1)
        await asyncio.wait_for(task, 2)
        assert entered.is_set()

    asyncio.run(scenario())


def test_remote_lock_failure_does_not_enter(monkeypatch):
    monkeypatch.setattr(remote_lock, "_COMMAND", "exit 1")

    async def scenario():
        with pytest.raises(RuntimeError, match="could not be acquired"):
            async with remote_lock.remote_operation_lock(LocalConnection(), use_sudo=False):
                pytest.fail("entered without lock")

    asyncio.run(scenario())


def test_remote_lock_releases_after_exception(tmp_path, monkeypatch):
    monkeypatch.setattr(
        remote_lock, '_COMMAND',
        f"flock -x {tmp_path / 'lock'} sh -c 'printf \"wgoctopus-lock-ready\\n\"; cat >/dev/null'",
    )

    async def scenario():
        conn = LocalConnection()
        with pytest.raises(ValueError):
            async with remote_lock.remote_operation_lock(conn, use_sudo=False):
                raise ValueError('operation failed')
        async with remote_lock.remote_operation_lock(conn, use_sudo=False, timeout=2):
            pass

    asyncio.run(scenario())
