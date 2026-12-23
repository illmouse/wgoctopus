"""Agent HTTP sessions over an outbound SSH local-forward tunnel."""

import asyncio
import os
import tempfile
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import asyncssh
import httpx

from .config import Settings
from .crypto import Crypto
from .ssh_pool import SshPool


def host_key_client(node, settings, *, on_accept=None):
    """Build the same strict-known-hosts/TOFU verifier for SSH clients."""
    known_hosts = settings.ssh_known_hosts or str(Path.home() / ".ssh" / "known_hosts")
    known_path = Path(known_hosts)
    known_path.parent.mkdir(parents=True, exist_ok=True)
    entry_host = node.ssh_host if node.ssh_port == 22 else f"[{node.ssh_host}]:{node.ssh_port}"
    known = known_path.read_text() if known_path.exists() else ""

    def validate(host, addr, port, key):
        public_key = key.export_public_key().decode().strip()
        matching = [line.split() for line in known.splitlines() if line.strip() and not line.lstrip().startswith("#")
                    and entry_host in line.split()[0].split(",")]
        if matching:
            return any(len(fields) >= 3 and fields[1:] == public_key.split() for fields in matching)
        if not settings.ssh_tofu:
            return False
        content = known + ("" if not known or known.endswith("\n") else "\n") + f"{entry_host} {public_key}\n"
        fd, temp_name = tempfile.mkstemp(dir=known_path.parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as temp_file:
                temp_file.write(content)
            os.replace(temp_name, known_path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
        return True

    class HostKeyClient(asyncssh.SSHClient):
        def validate_host_public_key(self, host, addr, port, key):
            accepted = validate(host, addr, port, key)
            if accepted and on_accept is not None:
                on_accept(key.get_fingerprint())
            return accepted
    return HostKeyClient


class AgentSession:
    def __init__(self, client):
        self._client = client

    def diagnostic_identity(self):
        return {"transport": "unverified", "host_key_fingerprint": None, "peer_address": None}

    def verified_identity_receipt(self):
        return None

    def diagnostic_connection_current(self):
        return True

    async def request(self, method, path, *, json=None, params=None, timeout=30):
        return await self._client.request(method, path, json=json, params=params, timeout=timeout)


class AgentTransport:
    async def open(self, node):
        raise NotImplementedError


class _PooledSession(AgentSession):
    """Session over the shared tunnel; reports tunnel health back to the pool."""

    def __init__(self, client, pool, entry):
        super().__init__(client)
        self._pool, self._entry = pool, entry

    def verified_identity_receipt(self):
        if not self.diagnostic_connection_current():
            return None
        return self._entry.identity_receipt

    def diagnostic_identity(self):
        key = self._entry.conn.get_server_host_key()
        peer = self._entry.conn.get_extra_info("peername")
        return {"transport": "ssh",
                "host_key_fingerprint": key.get_fingerprint() if key else None,
                "peer_address": list(peer[:2]) if peer else None}

    def diagnostic_connection_current(self):
        return (self._pool._entries.get(self._entry.key) is self._entry
                and not self._entry.conn.is_closed())

    async def request(self, method, path, **kwargs):
        try:
            response = await super().request(method, path, **kwargs)
        except httpx.TransportError:
            # Timeout/reset through the tunnel: distinguish a dead SSH connection
            # from a merely slow or stopped agent, and drop the former.
            await self._pool.verify(self._entry)
            raise
        self._pool.touch(self._entry)
        return response


class SshTunnelTransport(AgentTransport):
    """Agent access through a persistent per-node SSH connection (see ssh_pool)."""

    def __init__(self, settings: Settings | None = None, *, crypto: Crypto | None = None,
                 pool: SshPool | None = None, session_factory=None):
        self.settings = settings or Settings.from_env()
        self.crypto = crypto or Crypto()
        if pool is None and session_factory is None:
            from .db import make_engine, make_session_factory
            session_factory = make_session_factory(make_engine())
        self.pool = pool or SshPool(self.settings, self.crypto, session_factory=session_factory)

    async def close(self):
        await self.pool.close_all()

    @asynccontextmanager
    async def open(self, node):
        entry = await self.pool.acquire(node)
        token = self.crypto.decrypt(node.agent_token_enc)
        client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{entry.port}",
                                   headers={"Authorization": f"Bearer {token}"})
        try:
            yield _PooledSession(client, self.pool, entry)
        except asyncio.CancelledError:
            self.pool.schedule_verify(entry)  # a cancelled/timed-out op may mean a hung tunnel
            raise
        finally:
            await client.aclose()


class DirectHttpTransport(AgentTransport):
    def __init__(self, settings: Settings | None = None, *, crypto: Crypto | None = None):
        self.settings = settings or Settings.from_env()
        self.crypto = crypto or Crypto()
        if self.settings.transport != "direct":
            raise ValueError("direct transport requires WGOCTOPUS_TRANSPORT=direct")

    @asynccontextmanager
    async def open(self, node):
        token = self.crypto.decrypt(node.agent_token_enc)
        client = httpx.AsyncClient(
            base_url=f"http://{node.ssh_host}:{node.agent_port}",
            headers={"Authorization": f"Bearer {token}"})
        try:
            yield AgentSession(client)
        finally:
            await client.aclose()


class PullTransport(AgentTransport):
    def __init__(self, server, *, settings=None, crypto=None):
        self.server, self.settings = server, settings or Settings.from_env()
        self.crypto = crypto or Crypto()

    @asynccontextmanager
    async def open(self, node):
        port = self.server.get_port(node.id)
        if port is None:
            raise ConnectionError("pull tunnel not connected")
        client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", headers={
            "Authorization": f"Bearer {self.crypto.decrypt(node.agent_token_enc)}"})
        try:
            yield AgentSession(client)
        finally:
            await client.aclose()


class AutoTransport(AgentTransport):
    def __init__(self, ssh_transport, pull_transport, server):
        self.ssh_transport, self.pull_transport, self.server = ssh_transport, pull_transport, server

    @asynccontextmanager
    async def open(self, node):
        stack = AsyncExitStack()
        try:
            session = await stack.enter_async_context(self.ssh_transport.open(node))
        except (OSError, asyncssh.Error, TimeoutError, ValueError):
            await stack.aclose()
            if not self.server.is_connected(node.id):
                raise
            async with self.pull_transport.open(node) as session:
                yield session
        else:
            try:
                yield session
            finally:
                await stack.aclose()


class RoutingTransport(AgentTransport):
    def __init__(self, settings, server=None, *, crypto=None, pool=None, session_factory=None):
        self.settings, self.server = settings, server
        self.ssh = (DirectHttpTransport(settings, crypto=crypto) if settings.transport == "direct"
                    else SshTunnelTransport(settings, crypto=crypto, pool=pool, session_factory=session_factory))
        self.pull = PullTransport(server, settings=settings, crypto=crypto) if server else None

    def open(self, node):
        if node.mgmt_mode == "push":
            return self.ssh.open(node)
        if node.mgmt_mode == "pull":
            return self.pull.open(node) if self.pull else _not_connected()
        if node.mgmt_mode == "auto":
            if self.pull:
                return AutoTransport(self.ssh, self.pull, self.server).open(node)
            return self.ssh.open(node)
        return _not_connected()


@asynccontextmanager
async def _not_connected():
    raise ConnectionError("pull tunnel not connected")
    yield
