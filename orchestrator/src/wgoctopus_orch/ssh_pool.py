"""Persistent per-node SSH connections shared by every push-mode operation.

Design
------
* One long-lived ``asyncssh`` connection per node plus one cached local
  forward listener (``127.0.0.1:<ephemeral>`` -> agent port).  Every operation
  (health, reconcile, scrape, stats refresh) only opens a short-lived HTTP
  client against that local listener, which asyncssh turns into one cheap
  ``direct-tcpip`` channel. Host key verification uses the node's approved
  identity and authentication happens once per connect.
* Entries are indexed by node id, with connection settings and the approved
  host key, address, port and identity revision in their fingerprint. A
  mismatch drops and re-dials the connection.
* A per-node ``asyncio.Lock`` serialises connect/reconnect; concurrent callers
  wait on the same attempt.  A failed attempt starts a shared backoff
  (``min(5 * 2**(n-1), 300)`` seconds, +-20% jitter, reset on success); while
  it runs, callers fail fast with :class:`SshBackoffError` and nothing dials.
* Hung-connection detection: tightened SSH keepalives (configurable), bounded
  per-operation timeouts, a liveness check after any transport-level failure
  of an operation, and a background watchdog.  The liveness check opens a
  ``direct-tcpip`` channel to the agent port over the connection and closes it
  again.  It needs no exec/shell permission (the same forwarding permission
  the tunnel already requires) and exercises the whole path: TCP, SSH
  transport, channel multiplexing.  ``ChannelOpenError`` (agent port closed)
  counts as alive because the SSH side answered; timeout, ``ConnectionLost``
  or ``OSError`` count as dead and the connection is aborted.
"""

import asyncio
import contextlib
import logging
import os
import random
import secrets
import time
from dataclasses import dataclass, field

import asyncssh
from sqlalchemy import select

from . import node_identity, ssh_identity, ssh_keys
from .config import Settings
from .crypto import Crypto
from .models import Node

log = logging.getLogger(__name__)

BACKOFF_MIN = 5.0
BACKOFF_MAX = 300.0
CLOSE_WAIT = 5.0


class SshBackoffError(ConnectionError):
    """Raised without dialing while a node's reconnect backoff is running."""

    def __init__(self, node_key, remaining, code=None):
        super().__init__(f"ssh reconnect backoff for node {node_key}: {remaining:.0f}s remaining")
        self.node_key, self.remaining, self.code = node_key, remaining, code


@dataclass
class SshNodeState:
    state: str = "down"  # connected | connecting | backoff | down
    connected_since: float | None = None  # wall clock
    last_ok_at: float | None = None  # wall clock
    last_error: str | None = None
    failure_code: str | None = None
    reconnect_count: int = 0
    consecutive_failures: int = 0
    connect_failures_total: int = 0
    connects_total: int = 0
    backoff_until: float | None = None  # pool clock; internal


@dataclass(frozen=True)
class VerifiedSshReceipt:
    node_key: object
    address: tuple
    peer_address: tuple
    host_key_fingerprint: str
    generation: str


@dataclass(eq=False)
class SshEntry:
    key: object
    conn: object
    listener: object
    port: int
    agent_port: int
    fingerprint: tuple
    check: asyncio.Future | None = field(default=None, repr=False)
    identity_receipt: VerifiedSshReceipt | None = field(default=None, repr=False)


class SshPool:
    def __init__(self, settings: Settings | None = None, crypto: Crypto | None = None, *, session_factory=None,
                 clock=time.monotonic, wall=time.time, random_fn=random.random,
                 backoff_min=BACKOFF_MIN, backoff_max=BACKOFF_MAX):
        self.settings = settings or Settings.from_env()
        self._crypto = crypto
        self.session_factory = session_factory  # identity and database default SSH key
        self.clock, self.wall, self.random_fn = clock, wall, random_fn
        self.backoff_min, self.backoff_max = backoff_min, backoff_max
        self._entries: dict[object, SshEntry] = {}
        self._states: dict[object, SshNodeState] = {}
        self._backoff_fp: dict[object, tuple] = {}
        self._locks: dict[object, asyncio.Lock] = {}
        self._tasks: set[asyncio.Task] = set()
        self._loop = None

    @property
    def crypto(self):
        if self._crypto is None:  # lazy: the master key is only needed once a node is dialed
            self._crypto = Crypto()
        return self._crypto

    @crypto.setter
    def crypto(self, value):
        self._crypto = value

    # -- keys ---------------------------------------------------------------
    @staticmethod
    def key_for(node):
        ident = getattr(node, "id", None)
        return ident if ident is not None else (node.ssh_host, node.ssh_port, node.ssh_user)

    def _fingerprint(self, node):
        settings = self.settings
        try:
            key_mtime = os.stat(settings.ssh_key_file).st_mtime_ns if settings.ssh_key_file else None
        except OSError:
            key_mtime = None
        return (node.ssh_host, node.ssh_port, node.ssh_user, node.agent_port,
                getattr(node, "ssh_private_key_enc", None), getattr(node, "ssh_password_enc", None),
                getattr(node, "ssh_key_id", None),
                settings.ssh_key_file, key_mtime, settings.ssh_key_passphrase_file,
                settings.ssh_known_hosts, settings.ssh_tofu,
                # key rows are immutable and ids are never reused, so the id identifies the key material
                None if settings.ssh_key_file else getattr(settings, "ssh_default_key_id", None))

    @staticmethod
    def _alive(entry):
        return not entry.conn.is_closed()

    def _state(self, key):
        return self._states.setdefault(key, SshNodeState())

    def _approved_identity(self, node):
        return ssh_identity.load_approved_identity(self.session_factory, node)

    # -- acquire ------------------------------------------------------------
    async def acquire(self, node) -> SshEntry:
        """Return a live entry for ``node``, connecting (once) if necessary."""
        self._loop = asyncio.get_running_loop()
        key = self.key_for(node)
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            try:
                identity = self._approved_identity(node)
            except Exception:
                entry = self._entries.get(key)
                if entry is not None:
                    await self._drop(entry, "node identity is not approved")
                raise
            fingerprint = self._fingerprint(node) + (identity.raw_host, identity.port, identity.public_key, identity.revision)
            entry = self._entries.get(key)
            if entry is not None:
                if entry.fingerprint != fingerprint:
                    await self._drop(entry, "connection parameters changed", graceful=True)
                    self._state(key).backoff_until = None
                    self._backoff_fp.pop(key, None)
                elif not self._alive(entry):
                    await self._drop(entry, "connection lost")
                else:
                    return entry
            state = self._state(key)
            if self._backoff_fp.get(key) not in (None, fingerprint):
                state.backoff_until = None  # parameters changed since the failure
            if state.backoff_until is not None:
                remaining = state.backoff_until - self.clock()
                if remaining > 0:
                    state.state = "backoff"
                    raise SshBackoffError(key, remaining, state.failure_code)
            state.state = "connecting"
            try:
                conn, listener = await self._dial(node, identity)
                try:
                    if not ssh_identity.recheck_approved_identity(self.session_factory, node, identity):
                        raise ssh_identity.IdentityFailure("identity_changed")
                except BaseException:
                    listener.close()
                    conn.abort()
                    raise
            except asyncio.CancelledError:
                state.state = "down"
                raise
            except Exception as exc:
                state.consecutive_failures += 1
                state.connect_failures_total += 1
                state.last_error = type(exc).__name__
                state.failure_code = exc.code if isinstance(exc, ssh_identity.IdentityFailure) else None
                delay = min(self.backoff_min * 2 ** (state.consecutive_failures - 1), self.backoff_max)
                delay = min(delay * (.8 + .4 * self.random_fn()), self.backoff_max)
                state.backoff_until = self.clock() + delay
                self._backoff_fp[key] = fingerprint
                state.state = "backoff"
                log.warning("SSH connect to node %s failed (%s); backing off %.0fs", key, type(exc).__name__, delay)
                raise
            entry = SshEntry(key, conn, listener, listener.get_port(), node.agent_port, fingerprint)
            entry.identity_receipt = getattr(conn, "_wgoctopus_identity_receipt", None)
            self._entries[key] = entry
            now = self.wall()
            state.state, state.connected_since, state.last_ok_at = "connected", now, now
            state.consecutive_failures, state.backoff_until, state.last_error, state.failure_code = 0, None, None, None
            self._backoff_fp.pop(key, None)
            state.connects_total += 1
            state.reconnect_count = state.connects_total - 1
            return entry

    async def _dial(self, node, identity):
        settings, crypto = self.settings, self.crypto
        raw_host, port, revision = identity.raw_host, identity.port, identity.revision
        presented = []

        class RejectUnknownKey(asyncssh.SSHClient):
            def validate_host_public_key(self, host, addr, port, key):
                presented.append(key.export_public_key())
                return False
        password_enc = getattr(node, "ssh_password_enc", None)
        resolved = ssh_keys.resolve_client_key(node, settings, crypto, self.session_factory)
        client_keys = [resolved.key] if resolved else None
        if not client_keys and not password_enc:
            raise ValueError("node SSH key or WGOCTOPUS_SSH_KEY_FILE is required")
        try:
            conn = await asyncssh.connect(
                identity.canonical_host, port=port, username=node.ssh_user,
                client_keys=client_keys,
                password=crypto.decrypt(password_enc) if password_enc else None,
                known_hosts=ssh_identity.strict_known_hosts(identity),
                client_factory=RejectUnknownKey, config=None,
                x509_trusted_certs=None, x509_trusted_cert_paths=[], gss_kex=False,
                connect_timeout=settings.ssh_connect_timeout,
                keepalive_interval=settings.ssh_keepalive_interval,
                keepalive_count_max=settings.ssh_keepalive_count,
            )
        except Exception:
            if presented:
                try:
                    with self.session_factory.begin() as session:
                        node_identity.record_observation(session, node.id, raw_host, port, presented[-1], revision)
                except node_identity.IdentityConflict:
                    pass
                raise ssh_identity.IdentityFailure("identity_mismatch") from None
            raise
        try:
            key = conn.get_server_host_key()
            peer = conn.get_extra_info("peername")
            if key and peer and key == asyncssh.import_public_key(identity.public_key):
                conn._wgoctopus_identity_receipt = VerifiedSshReceipt(
                    self.key_for(node), (node.ssh_host, node.ssh_port, node.ssh_user, node.agent_port, node.mgmt_mode),
                    tuple(peer[:2]), key.get_fingerprint(), secrets.token_urlsafe(24))
            listener = await conn.forward_local_port("127.0.0.1", 0, "127.0.0.1", node.agent_port)
        except BaseException:
            conn.abort()
            raise
        return conn, listener

    # -- liveness / teardown --------------------------------------------------
    def touch(self, entry):
        """Record end-to-end success (an HTTP response came back through the tunnel)."""
        if self._entries.get(entry.key) is entry:
            self._state(entry.key).last_ok_at = self.wall()

    async def probe(self, entry) -> bool:
        timeout = max(.1, min(5.0, self.settings.ssh_connect_timeout))
        try:
            _, writer = await asyncio.wait_for(
                entry.conn.open_connection("127.0.0.1", entry.agent_port), timeout)
        except asyncssh.ChannelOpenError:
            return True  # SSH answered; only the agent port refused
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - timeout, ConnectionLost, OSError ... all mean dead
            return False
        writer.close()
        return True

    async def verify(self, entry) -> bool:
        """Probe ``entry`` (shared between callers); tear it down if dead."""
        if self._entries.get(entry.key) is not entry:
            return False
        if entry.check is None or entry.check.done():
            entry.check = asyncio.ensure_future(self._verify(entry))
        return await asyncio.shield(entry.check)

    async def _verify(self, entry):
        if not self._alive(entry):
            await self._drop(entry, "connection lost")
            return False
        if await self.probe(entry):
            self.touch(entry)
            return True
        await self._drop(entry, "liveness probe failed")
        return False

    def schedule_verify(self, entry):
        """Fire-and-forget verify (used when an operation was cancelled)."""
        task = asyncio.ensure_future(self.verify(entry))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _drop(self, entry, reason, *, graceful=False):
        if self._entries.get(entry.key) is not entry:
            return
        del self._entries[entry.key]
        state = self._state(entry.key)
        state.state, state.connected_since, state.last_error = "down", None, reason
        log.warning("SSH connection to node %s closed: %s", entry.key, reason)
        await self._close_entry(entry, graceful)

    async def _close_entry(self, entry, graceful):
        with contextlib.suppress(Exception):
            entry.listener.close()
        with contextlib.suppress(Exception):
            entry.conn.close() if graceful else entry.conn.abort()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(entry.conn.wait_closed(), CLOSE_WAIT)

    async def close_node(self, key):
        """Close and forget everything about a node (deleted/disabled/not push)."""
        entry = self._entries.pop(key, None)
        self._states.pop(key, None)
        self._backoff_fp.pop(key, None)
        if entry:
            await self._close_entry(entry, True)

    def request_close(self, key):
        """Thread-safe fire-and-forget close_node for synchronous API handlers."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        asyncio.run_coroutine_threadsafe(self.close_node(key), loop)

    async def close_all(self):
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for key in list(self._entries):
            await self.close_node(key)

    # -- watchdog ----------------------------------------------------------------
    async def watchdog_once(self, session_factory=None):
        if session_factory is not None:
            with session_factory() as session:
                wanted = set(session.scalars(
                    select(Node.id).where(Node.enabled.is_(True), Node.mgmt_mode != "pull")))
            for key in [k for k in self._entries if isinstance(k, int) and k not in wanted]:
                await self.close_node(key)
        await asyncio.gather(*(self.verify(e) for e in list(self._entries.values())),
                             return_exceptions=True)

    async def run_watchdog(self, stop_event, session_factory=None):
        if self.settings.ssh_watchdog_interval <= 0:
            return
        while not stop_event.is_set():
            interval = self.settings.ssh_watchdog_interval  # re-read each cycle (live settings)
            if interval <= 0:
                interval = 30  # disabled at runtime: idle until re-enabled or stopped
            try:
                if self.settings.ssh_watchdog_interval > 0:
                    await self.watchdog_once(session_factory)
            except Exception as exc:  # noqa: BLE001 - watchdog must keep running
                log.error("SSH watchdog failed (%s)", type(exc).__name__)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except TimeoutError:
                pass

    # -- observability -----------------------------------------------------------
    def snapshot(self):
        """Read-only copy of per-node state (safe to call from other threads)."""
        result = {}
        for key, state in list(self._states.items()):
            copy = SshNodeState(**vars(state))
            entry = self._entries.get(key)
            dead = copy.state == "connected" and (entry is None or not self._alive(entry))
            expired = copy.state == "backoff" and (copy.backoff_until or 0) <= self.clock()
            if dead or expired:
                copy.state = "down"
            result[key] = copy
        return result

