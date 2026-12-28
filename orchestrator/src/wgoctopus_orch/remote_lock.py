"""Cooperative remote lock held by a dedicated SSH command."""

import asyncio
from contextlib import asynccontextmanager


# Both provisioning and key rotation must use this same root-owned lock file.
REMOTE_LOCK_PATH = "/run/lock/wgoctopus-operation.lock"
_COMMAND = (
    "flock -x " + REMOTE_LOCK_PATH
    + " sh -c 'printf \"wgoctopus-lock-ready\\n\"; cat >/dev/null'"
)
_READY = b"wgoctopus-lock-ready\n"


@asynccontextmanager
async def remote_operation_lock(conn, *, use_sudo, timeout=120):
    """Hold a cooperative lock until the context exits or SSH is lost.

    The command must run as root, including for management-user connections.
    An SSH disconnect is not proof that other remote commands have stopped.
    """
    command = f"sudo -n {_COMMAND}" if use_sudo else _COMMAND
    process = await conn.create_process(command, encoding=None)
    try:
        ready = await asyncio.wait_for(process.stdout.readline(), timeout)
        if ready != _READY:
            raise RuntimeError("remote operation lock could not be acquired")
        yield
    finally:
        process.close()
        await process.wait_closed()
