"""Persisted, restart-safe host provisioning jobs."""
import asyncio
import hashlib
import json
import logging
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

import asyncssh
from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError

from . import ssh_keys
from .remote_lock import remote_operation_lock
from .operation_queue import OperationQueue
from .diagnostic_secrets import redact
from .models import (
    Event,
    Node,
    NodeObserved,
    ProvisionCandidate,
    ProvisionHandoff,
    ProvisionJob,
    ProvisionStep,
    now_utc,
)
from . import ssh_identity


async def _await_cleanup(awaitable):
    task = asyncio.ensure_future(awaitable)
    cancellation = None
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as error:
            cancellation = error
    result = task.result()
    if cancellation is not None:
        raise cancellation
    return result


class ProvisionError(Exception):
    """Safe-to-persist provisioning failure."""


class ProvisionFinalizationUncertain(ProvisionError):
    """Remote work completed, but final database outcome is uncertain."""


@dataclass
class ExecResult:
    rc: int
    out: str
    err: str


class Executor(Protocol):
    use_sudo: bool
    async def run(self, cmd: str, *, stdin: bytes | None = None, stdin_path: Path | None = None,
                  timeout: float = 120, check: bool = True) -> ExecResult: ...
    async def close(self): ...


def _text(data):
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return data or ""


def _keyonly_options():
    return {"config": None, "client_certs": [], "agent_path": None, "pkcs11_provider": None,
                  "password_auth": False, "kbdint_auth": False, "host_based_auth": False,
                  "gss_auth": False, "public_key_auth": True, "preferred_auth": "publickey",
                  "disable_trivial_auth": True}


class SshExecutor:
    def __init__(self, conn, use_sudo=False, crypto=None, session_factory=None, identity=None):
        self.conn, self.use_sudo = conn, use_sudo
        self.crypto = crypto
        self.session_factory, self.identity = session_factory, identity

    async def run(self, cmd, *, stdin=None, stdin_path=None, timeout=120, check=True):
        safe_cmd = f"sudo -n sh -c {shlex.quote(cmd)}" if self.use_sudo else cmd
        process = await self.conn.create_process(safe_cmd, encoding=None)
        try:
            if stdin is not None:
                process.stdin.write(stdin)
                process.stdin.write_eof()
            elif stdin_path is not None:
                with Path(stdin_path).open("rb") as source:  # noqa: ASYNC230
                    while chunk := await asyncio.to_thread(source.read, 65536):
                        process.stdin.write(chunk)
                        await process.stdin.drain()
                process.stdin.write_eof()
            result = await asyncio.wait_for(process.wait(), timeout)
        except BaseException:
            process.close()
            raise
        out, err = (_text(result.stdout), _text(result.stderr))
        rc = result.exit_status
        if rc is None:
            raise ProvisionError(f"command outcome unknown (no exit status); stdout: {out} stderr: {err}")
        if check and rc:
            raise ProvisionError(f"command failed (rc={rc}); stdout: {out} stderr: {err}")
        return ExecResult(rc, out, err)

    async def close(self):
        self.conn.close()
        await self.conn.wait_closed()

    async def verify_management(self, node, settings):
        executor = await self.open_verified_management(node, settings)
        await _await_cleanup(executor.close())

    async def open_verified_management(self, node, settings):
        if getattr(self, 'approved_host_fingerprint', None):
            executor = await open_pinned_management_executor(
                node, settings, self.crypto, self.approved_host_fingerprint)
            try:
                result = await executor.conn.run("sudo -n true", check=False)
                if result.exit_status != 0:
                    raise ProvisionError("management SSH key lacks passwordless sudo")
            except BaseException:
                await _await_cleanup(executor.close())
                raise
            return executor
        key = asyncssh.import_private_key(self.crypto.decrypt(node.ssh_private_key_enc))
        options = _keyonly_options()
        options.pop("config")
        conn = await ssh_identity.connect_approved(self.session_factory, node, self.identity,
            username=node.ssh_user, client_keys=[key],
            connect_timeout=settings.ssh_connect_timeout, **options)
        try:
            result = await conn.run("sudo -n true", check=False)
            if result.exit_status != 0:
                raise ProvisionError("management SSH key lacks passwordless sudo")
        except BaseException:
            conn.close()
            await _await_cleanup(conn.wait_closed())
            raise
        return SshExecutor(conn, node.ssh_user != "root", self.crypto, self.session_factory, self.identity)


async def open_pinned_management_executor(node, settings, crypto, approved_host_fingerprint):
    """Connect using the stored management key and an approved host fingerprint."""
    if not isinstance(approved_host_fingerprint, str) or not re.fullmatch(
            r"SHA256:[A-Za-z0-9+/]{43}", approved_host_fingerprint):
        raise ProvisionError("approved SSH host key fingerprint is required")
    if not node.ssh_private_key_enc or not node.ssh_public_key:
        raise ProvisionError("stored management SSH identity is required")
    try:
        key = asyncssh.import_private_key(crypto.decrypt(node.ssh_private_key_enc))
        public_key = asyncssh.import_public_key(node.ssh_public_key)
        if key.export_public_key().split()[:2] != public_key.export_public_key().split()[:2]:
            raise ValueError("key mismatch")
    except (ValueError, asyncssh.KeyImportError) as exc:
        raise ProvisionError("stored management SSH identity is inconsistent") from exc

    class PinnedHostKeyClient(asyncssh.SSHClient):
        def validate_host_public_key(self, host, addr, port, host_key):
            return host_key.get_fingerprint() == approved_host_fingerprint

    conn = await asyncssh.connect(node.ssh_host, port=node.ssh_port, username=node.ssh_user,
        client_keys=[key], known_hosts=(), client_factory=PinnedHostKeyClient,
        connect_timeout=settings.ssh_connect_timeout, **_keyonly_options())
    executor = SshExecutor(conn, node.ssh_user != "root", crypto)
    executor.approved_host_fingerprint = approved_host_fingerprint
    return executor


async def open_executor(node, settings, crypto=None, session_factory=None, *, bootstrap_auth_policy="mixed"):
    password_enc = getattr(node, "ssh_password_enc", None)
    if (getattr(node, "ssh_private_key_enc", None) or password_enc or session_factory is not None) and crypto is None:
        from .crypto import Crypto
        crypto = Crypto()
    resolved = ssh_keys.resolve_client_key(node, settings, crypto, session_factory)
    client_keys = [resolved.key] if resolved else None
    if not client_keys and not password_enc:
        raise ProvisionError("node SSH credentials are required")
    if bootstrap_auth_policy not in {"mixed", "keyonly"}:
        raise ProvisionError("invalid bootstrap authentication policy")
    if bootstrap_auth_policy == "keyonly" and not resolved:
        raise ProvisionError("key-only bootstrap requires a resolved private key")
    kwargs = {}
    if bootstrap_auth_policy == "keyonly":
        kwargs = _keyonly_options()
    kwargs.pop("config", None)
    identity = ssh_identity.load_approved_identity(session_factory, node)
    conn = await ssh_identity.connect_approved(session_factory, node, identity, username=node.ssh_user,
        client_keys=client_keys, password=(crypto.decrypt(password_enc) if password_enc and not kwargs else None),
        connect_timeout=settings.ssh_connect_timeout, **kwargs)
    executor = SshExecutor(conn, node.ssh_user != "root", crypto, session_factory, identity)
    executor.bootstrap_user = node.ssh_user
    executor.bootstrap_auth_policy = bootstrap_auth_policy
    executor.bootstrap_auth_method = "publickey" if bootstrap_auth_policy == "keyonly" else "unknown"
    executor.bootstrap_public_key = resolved.key.export_public_key().decode().strip() if resolved else None
    return executor


@dataclass
class StepContext:
    node: object
    settings: object
    executor: Executor
    options: dict
    token: str = field(repr=False, default="")
    secrets: list[str] = field(default_factory=list, repr=False)
    extra: dict = field(default_factory=dict, repr=False)
    _lines: list[str] = field(default_factory=list, repr=False)
    commit_handoff: object | None = field(default=None, repr=False)
    prepare_candidate: object | None = field(default=None, repr=False)
    crypto_encrypt: object | None = field(default=None, repr=False)
    session_factory: object | None = field(default=None, repr=False)
    cleanup_transport: object | None = field(default=None, repr=False)

    def log(self, msg):
        self._lines.append(str(msg))


@dataclass
class Step:
    name: str
    fn: object


OPTION_TYPES = {"method": str, "mgmt_user": str, "image": str, "image_archive": str, "force_image": bool, "pull_server": str,
                "pull_host_key": str, "health_attempts": int, "health_interval": (int, float), "auto": bool,
                "login_user": str, "harden": bool, "delivery_mode": str, "agent_image_id": str,
                "image_digest": str, "expected_image_id": str, "agent_version": str, "bootstrap_auth_policy": str,
                "approved_host_fingerprint": str}


def validate_options(options):
    """Reject unknown option names and wrong types; returns a plain dict."""
    if options is None:
        return {}
    if not isinstance(options, dict):
        raise ProvisionError("options must be an object")
    for key, value in options.items():
        types = OPTION_TYPES.get(key)
        if types is None:
            raise ProvisionError(f"unknown option: {key}")
        if not isinstance(value, types) or (types is int and isinstance(value, bool)):
            raise ProvisionError(f"invalid option type: {key}")
    if options.get("method") not in {None, "docker", "systemd"}:
        raise ProvisionError("method must be docker or systemd")
    if options.get("bootstrap_auth_policy") not in {None, "mixed", "keyonly"}:
        raise ProvisionError("bootstrap_auth_policy must be mixed or keyonly")
    if options.get("delivery_mode") not in {None, "pull", "push"}:
        raise ProvisionError("delivery_mode must be pull or push")
    if options.get("image_digest") and not re.fullmatch(
        r"[^@\s]+@sha256:[0-9a-f]{64}", options["image_digest"]
    ):
        raise ProvisionError("image_digest must be repository@sha256:<64 lowercase hex>")
    return dict(options)


def candidate_context(node, username, executor):
    fields = (node.id, node.ssh_host, node.ssh_port, node.ssh_user, node.ssh_key_id,
              node.ssh_private_key_enc, node.ssh_public_key, node.ssh_password_enc,
              username, executor.bootstrap_user, executor.bootstrap_public_key)
    if getattr(executor, "bootstrap_auth_policy", "mixed") != "mixed":
        fields += (executor.bootstrap_auth_policy,)
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


class HandoffIdentityError(ProvisionError):
    pass


def validate_completed_handoff(session, node_id, snapshot, crypto):
    node = session.scalar(select(Node).where(Node.id == node_id).with_for_update())
    if node is None or any(getattr(node, field) != snapshot[field] for field in (
            "ssh_host", "ssh_port", "ssh_user", "ssh_private_key_enc", "ssh_public_key",
            "ssh_key_id", "ssh_password_enc", "mgmt_mode")):
        raise HandoffIdentityError("node identity changed during provisioning; retry after resolving drift")
    try:
        checkpoint = session.get(ProvisionHandoff, node_id)
        if (checkpoint is None or not node.ssh_host or not node.ssh_port or
                (checkpoint.original_host is not None and
                 (node.ssh_host, node.ssh_port) != (checkpoint.original_host, checkpoint.original_port))):
            raise ValueError("endpoint mismatch")
        if checkpoint.management_user and node.ssh_user != checkpoint.management_user:
            raise ValueError("management username missing or changed")
        if not checkpoint.bootstrap_user or node.ssh_user in ("root", checkpoint.bootstrap_user):
            raise ValueError("management identity is not independent")
        key = asyncssh.import_private_key(crypto.decrypt(node.ssh_private_key_enc))
        public = asyncssh.import_public_key(node.ssh_public_key)
        if key.export_public_key().split()[:2] != public.export_public_key().split()[:2]:
            raise ValueError("key mismatch")
        if checkpoint.bootstrap_public_key:
            bootstrap = asyncssh.import_public_key(checkpoint.bootstrap_public_key)
            if bootstrap.export_public_key().split()[:2] == public.export_public_key().split()[:2]:
                raise ValueError("bootstrap key reused")
    except (ValueError, TypeError, RuntimeError, asyncssh.KeyImportError):
        raise HandoffIdentityError("completed handoff identity cannot be verified; manual reconciliation required") from None


class ProvisionRunner:
    def __init__(self, session_factory, crypto, settings, executor_factory=open_executor, steps=None,
                 operation_manager=None):
        self.session_factory, self.crypto, self.settings = session_factory, crypto, settings
        if steps is None:
            from .provision_steps import STEPS
            steps = STEPS
        self.executor_factory, self.steps = executor_factory, list(steps)
        self.is_protected = lambda node: bool(getattr(node, "protected", False))
        self._tasks = {}
        self.operation_queue = OperationQueue(operation_manager) if operation_manager is not None else None

    async def manual_action_preflight(self, node_id, approved_host_fingerprint):
        from .provision_manual_preflight import manual_action_preflight
        return await manual_action_preflight(
            self.session_factory, self.crypto, self.settings, node_id, approved_host_fingerprint)

    def prepare_candidate(self, node_id, username, executor, expected_node=None, *, rotate_pending=False):
        if not hasattr(executor, "bootstrap_user") or not hasattr(executor, "bootstrap_public_key"):
            raise ProvisionError("bootstrap connection identity unavailable; handoff cannot be saved")
        with self.session_factory.begin() as s:
            if s.bind.dialect.name == "sqlite":
                s.connection().exec_driver_sql("BEGIN IMMEDIATE")
            node = s.scalar(select(Node).where(Node.id == node_id).with_for_update())
            context_hash = candidate_context(node, username, executor)
            if expected_node is not None and context_hash != candidate_context(expected_node, username, executor):
                raise ProvisionError("node identity changed during provisioning; retry after resolving drift")
            pending = s.get(ProvisionCandidate, node_id)
            if pending is not None and rotate_pending:
                expected_policy = getattr(executor, "bootstrap_auth_policy", "mixed")
                expected_key = (executor.bootstrap_public_key if
                    getattr(executor, "bootstrap_auth_method", "unknown") == "publickey" else None)
                if (pending.context_hash != context_hash or pending.bootstrap_auth_policy != expected_policy or
                        pending.bootstrap_public_key != expected_key):
                    raise ProvisionError("pending management identity context changed; resolve pending handoff before retry")
                old_key = asyncssh.import_private_key(self.crypto.decrypt(pending.private_key_enc))
                if (old_key.get_fingerprint() != pending.fingerprint or
                        old_key.export_public_key().decode().split()[:2] != pending.public_key.split()[:2]):
                    raise ProvisionError("pending management identity is inconsistent; resolve pending handoff before retry")
                s.delete(pending)
                s.flush()
                pending = None
            if pending is None:
                private_key = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
                key = asyncssh.import_private_key(private_key)
                public_key = key.export_public_key().decode().strip()
                pending = ProvisionCandidate(node_id=node_id, context_hash=context_hash,
                    public_key=public_key, fingerprint=key.get_fingerprint(),
                    private_key_enc=self.crypto.encrypt(private_key),
                    bootstrap_auth_policy=getattr(executor, "bootstrap_auth_policy", "mixed"),
                    bootstrap_public_key=(executor.bootstrap_public_key if
                        getattr(executor, "bootstrap_auth_method", "unknown") == "publickey" else None))
                s.add(pending)
                s.flush()
            else:
                expected_policy = getattr(executor, "bootstrap_auth_policy", "mixed")
                expected_bootstrap_key = (executor.bootstrap_public_key if
                    getattr(executor, "bootstrap_auth_method", "unknown") == "publickey" else None)
                if (pending.context_hash != context_hash or pending.bootstrap_auth_policy != expected_policy or
                        pending.bootstrap_public_key != expected_bootstrap_key):
                    raise ProvisionError("pending management identity context changed; resolve pending handoff before retry")
                private_key = self.crypto.decrypt(pending.private_key_enc)
                key = asyncssh.import_private_key(private_key)
                if (key.get_fingerprint() != pending.fingerprint or
                        key.export_public_key().decode().split()[:2] != pending.public_key.split()[:2]):
                    raise ProvisionError("pending management identity is inconsistent; resolve pending handoff before retry")
                public_key = pending.public_key
            return private_key, public_key

    def create_job(self, node_id, options=None, confirm_protected=False, *, automatic=False):
        with self.session_factory.begin() as s:
            if s.bind.dialect.name == "sqlite":
                s.connection().exec_driver_sql("BEGIN IMMEDIATE")
            node = s.scalar(select(Node).where(Node.id == node_id).with_for_update())
            if node is None:
                raise ProvisionError("node not found")
            if automatic:
                observed = s.get(NodeObserved, node_id)
                if observed is not None and observed.quarantine_node_revision is not None:
                    raise ProvisionError('node revision quarantine requires operator action')
            if self.is_protected(node) and not confirm_protected:
                raise ProvisionError("confirmation required")
            active = s.scalar(select(ProvisionJob).where(ProvisionJob.node_id == node_id,
                ProvisionJob.state.in_(("queued", "running"))).limit(1))
            if active:
                raise ProvisionError("provisioning already in progress")
            options = dict(options or {})
            method = options.get("method", (node.provision_options or {}).get("method", "docker"))
            if method not in {"docker", "systemd"}:
                raise ProvisionError("method must be docker or systemd")
            options["method"] = method
            node.provision_options = {**(node.provision_options or {}), "method": method}
            job = ProvisionJob(node_id=node_id, state="queued", options=options)
            s.add(job)
            s.flush()
            s.add_all(ProvisionStep(job_id=job.id, seq=i, name=step.name, state="pending") for i, step in enumerate(self.steps))
            job_id = job.id
        return job_id

    async def run_job_checked(self, job_id):
        """Run a job and raise a sanitized error unless it succeeds."""
        try:
            error = await self.run_job(job_id, _report_error=True)
        except SQLAlchemyError:
            raise ProvisionError("provisioning database error") from None
        if error is not None:
            raise ProvisionError(error)

    async def run_job(self, job_id, *, _report_error=False):
        executor, token = None, ""
        lock = None
        ctx = None
        setup_phase = "preparation"
        finalizing = False
        finalization_db_error = False
        closed_executors = set()

        # Close failures are diagnostic only, including after successful work.
        async def close_executors(*, suppress_cancel=False):
            nonlocal lock
            if lock is not None:
                try:
                    await lock.__aexit__(None, None, None)
                except Exception:  # noqa: BLE001
                    logging.getLogger(__name__).warning("remote lock close failed")
                finally:
                    lock = None
            for item in (executor, ctx.executor if ctx else None):
                if item is None or id(item) in closed_executors:
                    continue
                closed_executors.add(id(item))
                try:
                    await item.close()
                except asyncio.CancelledError:
                    if not suppress_cancel:
                        raise
                except Exception:  # noqa: BLE001
                    logging.getLogger(__name__).warning("provisioning executor close failed")
        with self.session_factory.begin() as s:
            if s.bind.dialect.name == "sqlite":
                s.connection().exec_driver_sql("BEGIN IMMEDIATE")
            node_id = s.scalar(select(ProvisionJob.node_id).where(ProvisionJob.id == job_id))
            if node_id is None:
                return "provisioning job not found" if _report_error else None
            s.scalar(select(Node).where(Node.id == node_id).with_for_update())
            active = s.scalar(select(ProvisionJob.id).where(ProvisionJob.node_id == node_id,
                ProvisionJob.id != job_id, ProvisionJob.state == "running").limit(1))
            if active:
                return "another provisioning job is running" if _report_error else None
            claimed = s.execute(update(ProvisionJob).where(ProvisionJob.id == job_id,
                ProvisionJob.state == "queued").values(state="running", started_at=now_utc()))
            if claimed.rowcount != 1:
                return "provisioning job could not be claimed" if _report_error else None
            job = s.get(ProvisionJob, job_id)
            node = s.get(Node, job.node_id)
            snapshot = {k: getattr(node, k) for k in ("id", "name", "kind", "ssh_host", "ssh_port", "ssh_user", "mgmt_mode", "agent_port", "agent_token_enc", "ssh_private_key_enc", "ssh_public_key", "wan_interface", "hop_ip", "ssh_password_enc", "ssh_key_id")}
            options = dict(job.options or {})
            checkpoint = s.get(ProvisionHandoff, node.id)
            has_handoff = bool(checkpoint)
            manual_handoff = bool(checkpoint and checkpoint.status == "manual_action" and options.get("approved_host_fingerprint"))
            node_po = dict(node.provision_options or {})
            stored_ssh_user = node.ssh_user
            login = None if has_handoff or node.ssh_private_key_enc else (options.get("login_user") or node_po.get("login_user"))
            if login:
                snapshot["ssh_user"] = login
            subject = snapshot["name"]
            s.add(Event(kind="provision.started", subject=subject, data={"job_id": job_id}))
        try:
            if manual_handoff:
                if not options.get("approved_host_fingerprint"):
                    raise ProvisionError("manual handoff requires reconciliation; approved SSH host key fingerprint is required; bootstrap cleanup remains incomplete")
                from .provision_manual_preflight import _snapshot, verify_manual_handoff
                with self.session_factory() as s:
                    manual_snapshot = _snapshot(s, node_id)
                if tuple(snapshot[k] for k in ("ssh_host", "ssh_port", "ssh_user",
                        "ssh_private_key_enc", "ssh_public_key", "agent_port")) != manual_snapshot[0]:
                    raise ProvisionError("manual handoff changed during provisioning")
            if has_handoff:
                with self.session_factory.begin() as s:
                    if s.bind.dialect.name == "sqlite":
                        s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                    validate_completed_handoff(s, node_id, snapshot, self.crypto)
            snapshot["agent_token_enc"] = None
            from types import SimpleNamespace
            node_obj = SimpleNamespace(**snapshot)
            expected_node = SimpleNamespace(**{**snapshot, "ssh_user": stored_ssh_user})
            with self.session_factory() as s:
                token = self.crypto.decrypt(s.get(Node, snapshot["id"]).agent_token_enc)
            setup_phase = "connection"
            if manual_handoff:
                executor = await open_pinned_management_executor(
                    node_obj, self.settings, self.crypto, options.get("approved_host_fingerprint"))
                await verify_manual_handoff(self.session_factory, node_id, executor, manual_snapshot)
            elif has_handoff and self.executor_factory is open_executor:
                identity = ssh_identity.load_approved_identity(self.session_factory, node_obj)
                verifier = SshExecutor(None, crypto=self.crypto, session_factory=self.session_factory,
                                       identity=identity)
                executor = await verifier.open_verified_management(node_obj, self.settings)
            else:
                connection = (self.executor_factory(node_obj, self.settings, self.crypto, self.session_factory,
                                bootstrap_auth_policy=options.get("bootstrap_auth_policy", "mixed"))
                            if self.executor_factory is open_executor
                            else self.executor_factory(node_obj, self.settings))
                if asyncio.iscoroutine(connection) or isinstance(connection, asyncio.Future):
                    executor = await connection
                else:
                    executor = connection
            if isinstance(executor, SshExecutor):
                pending_lock = remote_operation_lock(executor.conn, use_sudo=executor.use_sudo)
                await pending_lock.__aenter__()
                lock = pending_lock
            if has_handoff:
                executor.bootstrap_user = checkpoint.bootstrap_user
                executor.bootstrap_public_key = checkpoint.bootstrap_public_key
                executor.bootstrap_auth_method = checkpoint.bootstrap_auth_method
                executor.bootstrap_auth_policy = 'keyonly' if checkpoint.bootstrap_auth_method == 'publickey' else 'mixed'

            def commit_handoff(username, private_key, public_key):
                nonlocal manual_snapshot
                encrypted = self.crypto.encrypt(private_key)
                with self.session_factory.begin() as s:
                    if s.bind.dialect.name == "sqlite":
                        s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                    row = s.scalar(select(Node).where(Node.id == snapshot["id"]).with_for_update())
                    pending = s.get(ProvisionCandidate, row.id)
                    if (pending is None or pending.context_hash != candidate_context(row, username, executor) or
                            self.crypto.decrypt(pending.private_key_enc) != private_key or
                            pending.public_key != public_key):
                        raise ProvisionError("pending management identity changed before handoff")
                    checkpoint = s.get(ProvisionHandoff, row.id)
                    if checkpoint is None:
                        if not hasattr(executor, "bootstrap_user") or not hasattr(executor, "bootstrap_public_key"):
                            raise ProvisionError("bootstrap connection identity unavailable; handoff cannot be saved")
                        auth_method = getattr(executor, "bootstrap_auth_method", "unknown")
                        if auth_method not in {"publickey", "password"}:
                            auth_method = "unknown"
                        bootstrap_key = pending.bootstrap_public_key if auth_method == "publickey" else None
                        if (auth_method == "publickey" and
                                (pending.bootstrap_auth_policy != "keyonly" or
                                 bootstrap_key != executor.bootstrap_public_key)):
                            raise ProvisionError("bootstrap identity changed before handoff")
                        if auth_method == "publickey" and not bootstrap_key:
                            auth_method = "unknown"
                        shared_key = bootstrap_key and bootstrap_key.split()[:2] == public_key.split()[:2]
                        if executor.bootstrap_user == username or shared_key:
                            status = "protected"
                        elif options.get("harden", True) is False:
                            status = "deferred"
                        elif auth_method != "publickey":
                            status = "manual_action"
                        else:
                            status = "pending"
                        checkpoint = ProvisionHandoff(node_id=row.id, bootstrap_user=executor.bootstrap_user,
                            bootstrap_public_key=bootstrap_key, bootstrap_auth_method=auth_method, status=status,
                            original_host=snapshot["ssh_host"], original_port=snapshot["ssh_port"],
                            harden_opt_in=options.get("harden") is True, management_user=username)
                        s.add(checkpoint)
                    row.ssh_user = username
                    row.ssh_private_key_enc = encrypted
                    row.ssh_public_key = public_key
                    row.ssh_password_enc = None
                    s.delete(pending)
                node_obj.ssh_user = username
                node_obj.ssh_private_key_enc = encrypted
                node_obj.ssh_public_key = public_key
                node_obj.ssh_password_enc = None
                snapshot.update(ssh_user=username, ssh_private_key_enc=encrypted,
                                ssh_public_key=public_key, ssh_password_enc=None)
                if manual_handoff:
                    with self.session_factory() as s:
                        manual_snapshot = _snapshot(s, node_id)

            setup_phase = "preparation"
            extra = {}
            if snapshot.get("ssh_private_key_enc"):
                extra["ssh_private_key"] = self.crypto.decrypt(snapshot["ssh_private_key_enc"])
            if snapshot.get("ssh_password_enc"):
                extra["ssh_password"] = self.crypto.decrypt(snapshot["ssh_password_enc"])
            ctx = StepContext(node_obj, self.settings, executor, options, token,
                              [token, extra.get("ssh_private_key", ""), extra.get("ssh_password", "")], extra,
                              commit_handoff=commit_handoff, crypto_encrypt=self.crypto.encrypt,
                              prepare_candidate=lambda name: self.prepare_candidate(snapshot["id"], name, executor, expected_node, rotate_pending=True),
                              session_factory=self.session_factory)
            if has_handoff:
                ctx.extra["management_handoff_confirmed"] = True
            from .provision_steps import harden, mgmt_user
            if any(step.fn is mgmt_user for step in self.steps):
                name = node_obj.ssh_user if has_handoff else options.get("mgmt_user", "wgoctopus")
                if has_handoff and options.get("mgmt_user", name) != name:
                    raise ProvisionError("management username differs from completed handoff")
                if has_handoff:
                    ctx.options = {**ctx.options, "mgmt_user": name}
                if name == "root" or not name.replace("-", "").replace("_", "").isalnum() or len(name) > 32:
                    raise ProvisionError("invalid mgmt_user")
                private, public = ctx.prepare_candidate(name)
                ctx.extra["pending_candidate"] = (private, public)
                ctx.secrets.append(private)
            setup_phase = None
            for seq, step in enumerate(self.steps):
                ctx._lines.clear()
                if manual_handoff:
                    with self.session_factory() as s:
                        if _snapshot(s, node_id) != manual_snapshot:
                            raise ProvisionError("manual handoff changed during provisioning")
                if has_handoff:
                    with self.session_factory.begin() as s:
                        if s.bind.dialect.name == "sqlite":
                            s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                        validate_completed_handoff(s, node_id, snapshot, self.crypto)
                with self.session_factory.begin() as s:
                    row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                    row.state, row.started_at, row.log = "running", now_utc(), ""
                try:

                    outcome = await step.fn(ctx)
                    state = "skipped" if outcome == "skipped" else "ok"
                except asyncio.CancelledError:
                    ctx.log("cancelled")
                    try:
                        with self.session_factory.begin() as s:
                            row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                            row.state, row.log, row.finished_at = "failed", redact("\n".join(ctx._lines), ctx.secrets), now_utc()
                    except SQLAlchemyError:
                        logging.getLogger(__name__).warning("provisioning cancellation database update failed")
                    raise
                except SQLAlchemyError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    msg = redact(str(exc) or f"provisioning step failed ({type(exc).__name__})", ctx.secrets)
                    if len(msg) > 1500:
                        msg = msg[:200] + " ... " + msg[-1295:]
                    log = redact("\n".join(ctx._lines), ctx.secrets)
                    log = f"{log}\n{msg}" if ctx._lines else msg
                    with self.session_factory.begin() as s:
                        row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                        row.state, row.log, row.finished_at = "failed", log, now_utc()
                        job = s.get(ProvisionJob, job_id)
                        job.state, job.error, job.finished_at = "failed", msg, now_utc()
                    self._event("provision.failed", subject, {"job_id": job_id})
                    return msg if _report_error else None
                with self.session_factory.begin() as s:
                    row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                    row.state, row.log, row.finished_at = state, redact("\n".join(ctx._lines), ctx.secrets), now_utc()
            close_task = asyncio.create_task(close_executors())
            cancelled = None
            while not close_task.done():
                try:
                    await asyncio.shield(close_task)
                except asyncio.CancelledError as exc:
                    cancelled = exc
            close_task.result()
            if cancelled is not None:
                raise cancelled
            finalizing = True
            with self.session_factory.begin() as s:
                if manual_handoff and _snapshot(s, node_id) != manual_snapshot:
                    raise ProvisionError("manual handoff changed during provisioning")
                if has_handoff:
                    if s.bind.dialect.name == "sqlite":
                        s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                    validate_completed_handoff(s, node_id, snapshot, self.crypto)
                job = s.get(ProvisionJob, job_id)
                job.state, job.finished_at = "succeeded", now_utc()
                node_row = s.get(Node, snapshot["id"])
                if node_row is not None:
                    if ctx.extra.get("pull_public_key"):
                        node_row.pull_public_key = ctx.extra["pull_public_key"]
                    if ctx.extra.get("agent_image_id"):
                        node_row.agent_image_id = ctx.extra["agent_image_id"]
                        node_row.agent_version = ctx.extra.get("agent_version")
                if options.get("agent_update"):
                    s.add(Event(kind="agent.updated", subject=subject, data={
                        "version": ctx.extra.get("agent_version", "unknown"),
                        "image_id": ctx.extra.get("agent_image_id", "unknown"),
                    }))
                s.add(Event(kind="provision.succeeded", subject=subject, data={"job_id": job_id}))
        except asyncio.CancelledError:
            try:
                with self.session_factory.begin() as s:
                    job = s.get(ProvisionJob, job_id)
                    if job:
                        job.state, job.error, job.finished_at = "cancelled", "cancelled", now_utc()
                self._event("provision.failed", subject, {"job_id": job_id})
            except SQLAlchemyError:
                logging.getLogger(__name__).warning("provisioning cancellation database update failed")
            raise
        except SQLAlchemyError:
            if finalizing:
                finalization_db_error = True
                raise ProvisionFinalizationUncertain("provisioning finalization database error; remote work completed, commit outcome may be unknown; reconcile before retry") from None
            raise
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, HandoffIdentityError):
                msg = "node identity changed or completed handoff identity cannot be verified; manual reconciliation required"
            elif isinstance(exc, (ProvisionError, ssh_identity.IdentityFailure)):
                try:
                    secrets = list(ctx.secrets) if ctx else [
                        self.crypto.decrypt(snapshot[key]) for key in
                        ("agent_token_enc", "ssh_private_key_enc", "ssh_password_enc")
                        if snapshot.get(key)
                    ]
                    secrets.append(token)
                    detail = (ssh_identity.IDENTITY_MESSAGES.get(exc.code, "SSH host identity verification failed.")
                              if isinstance(exc, ssh_identity.IdentityFailure) else str(exc))
                    msg = redact(detail, secrets)[:500]
                except Exception:  # noqa: BLE001
                    msg = f"provisioning setup failed ({setup_phase})"
            elif setup_phase:
                msg = f"provisioning setup failed ({setup_phase})"
            else:
                msg = f"provisioning failed ({type(exc).__name__})"
            with self.session_factory.begin() as s:
                job = s.get(ProvisionJob, job_id)
                if job:
                    job.state, job.error, job.finished_at = "failed", msg, now_utc()
            self._event("provision.failed", subject, {"job_id": job_id})
            if _report_error:
                return msg
        finally:
            close_task = asyncio.create_task(close_executors(suppress_cancel=True))
            cancelled = None
            while not close_task.done():
                try:
                    await asyncio.shield(close_task)
                except asyncio.CancelledError as exc:
                    cancelled = exc
            close_task.result()
            if cancelled is not None and not finalization_db_error:
                raise cancelled

    async def scan_addresses(self, node_id):
        """Manual address check over SSH (no host changes). Returns None for an unknown node."""
        from types import SimpleNamespace

        from .provision_addresses import scan_node
        with self.session_factory() as s:
            node = s.get(Node, node_id)
            if node is None:
                return None
            node_obj = SimpleNamespace(**{k: getattr(node, k) for k in (
                "id", "name", "kind", "ssh_host", "ssh_port", "ssh_user", "mgmt_mode", "agent_port",
                "ssh_private_key_enc", "ssh_public_key", "ssh_password_enc")}, agent_token_enc=None)
        executor = (self.executor_factory(node_obj, self.settings, self.crypto, self.session_factory)
                    if self.executor_factory is open_executor else self.executor_factory(node_obj, self.settings))
        if asyncio.iscoroutine(executor) or isinstance(executor, asyncio.Future):
            executor = await executor
        try:
            return await scan_node(executor, node_obj, self.session_factory)
        finally:
            await executor.close()

    def _event(self, kind, subject, data):
        with self.session_factory.begin() as s:
            s.add(Event(kind=kind, subject=subject, data=data))

    async def _run_auto_job(self, job_id, node_id, execute):
        from .node_writer import node_writer

        async with node_writer(self.session_factory, node_id):
            with self.session_factory.begin() as s:
                observed = s.get(NodeObserved, node_id)
                blocked = observed is not None and observed.quarantine_node_revision is not None
                if blocked:
                    s.execute(update(ProvisionJob).where(ProvisionJob.id == job_id, ProvisionJob.state == 'queued')
                              .values(state='failed', error='node revision quarantine requires operator action',
                                      finished_at=now_utc()))
            if blocked:
                raise ProvisionError('node revision quarantine requires operator action')
            return await execute(job_id)

    async def _run_queued(self, job_id, node_id, *, automatic=False):
        uncertain = None

        async def execute(ctx):
            nonlocal uncertain
            work = asyncio.create_task(self._run_auto_job(job_id, node_id, self.run_job_checked)
                                       if automatic else self.run_job_checked(job_id))
            signal = asyncio.create_task(ctx.wait_cancel())
            try:
                await asyncio.wait((work, signal), return_when=asyncio.FIRST_COMPLETED)
                if signal.done() and not work.done():
                    work.cancel()
                try:
                    return await work
                except ProvisionFinalizationUncertain as exc:
                    uncertain = exc
                    raise
                except asyncio.CancelledError:
                    if ctx.cancel_requested:
                        ctx.acknowledge_cancel()
                    raise
            finally:
                signal.cancel()
                await asyncio.gather(signal, return_exceptions=True)

        result = await self.operation_queue.run(f'node:{node_id}', execute)
        if result.state == 'cancelled':
            raise asyncio.CancelledError
        if result.state != 'succeeded':
            if uncertain is not None:
                raise uncertain
            raise ProvisionError('queued provisioning failed')
        return result

    def run_in_background(self, job_id, *, automatic_node_id=None):
        if job_id in self._tasks:
            return self._tasks[job_id]
        if self.operation_queue is None:
            task = asyncio.create_task(self._run_auto_job(job_id, automatic_node_id, self.run_job)
                                       if automatic_node_id is not None else self.run_job(job_id))
        else:
            with self.session_factory() as s:
                node_id = s.scalar(select(ProvisionJob.node_id).where(ProvisionJob.id == job_id))
            if node_id is None:
                raise ProvisionError('provisioning job not found')
            task = asyncio.create_task(self._run_queued(job_id, node_id, automatic=automatic_node_id is not None))
        self._tasks[job_id] = task

        def completed(done):
            if self._tasks.get(job_id) is done:
                self._tasks.pop(job_id, None)
            if self.operation_queue is not None and (done.cancelled() or done.exception() is not None):
                try:
                    state = 'cancelled' if done.cancelled() else 'failed'
                    with self.session_factory.begin() as s:
                        s.execute(update(ProvisionJob).where(ProvisionJob.id == job_id,
                            ProvisionJob.state == 'queued').values(state=state, error=state, finished_at=now_utc()))
                except Exception:  # noqa: BLE001
                    logging.getLogger(__name__).exception('could not finalize queued provisioning job')
            if not done.cancelled() and done.exception() is not None:
                error = done.exception()
                if isinstance(error, ProvisionFinalizationUncertain):
                    logging.getLogger(__name__).warning("background provisioning failed: %s", error)
                else:
                    logging.getLogger(__name__).warning("background provisioning failed")

        task.add_done_callback(completed)
        return task

    def cancel(self, job_id):
        task = self._tasks.get(job_id)
        if task is None:
            return False
        task.cancel()
        return True

    async def shutdown(self):
        for task in list(self._tasks.values()):
            task.cancel()
        await asyncio.gather(*self._tasks.values(), return_exceptions=True)

    def auto_provision(self):
        """Start first jobs for eligible auto nodes; retries require explicit action."""
        started = []
        with self.session_factory() as s:
            nodes = [(n.id, dict(n.provision_options or {})) for n in s.scalars(select(Node)) if
                     (n.provision_options or {}).get("auto") and not n.protected and n.enabled]
            attempted = set(s.scalars(select(ProvisionJob.node_id)))
        for node_id, options in nodes:
            if node_id in attempted:
                continue
            try:
                job_id = self.create_job(node_id, {k: v for k, v in options.items()
                                                  if k not in ('auto', 'approved_host_fingerprint')}, automatic=True)
            except ProvisionError:
                continue
            self.run_in_background(job_id, automatic_node_id=node_id)
            started.append(job_id)
        return started

    def active_jobs(self):
        return list(self._tasks)

    def job_view(self, job_id):
        with self.session_factory() as s:
            job = s.get(ProvisionJob, job_id)
            if not job:
                return None
            return {"id": job.id, "node_id": job.node_id, "state": job.state, "options": job.options,
                "error": job.error, "created_at": job.created_at, "started_at": job.started_at, "finished_at": job.finished_at,
                "steps": [{"name": r.name, "state": r.state, "log": r.log, "started_at": r.started_at, "finished_at": r.finished_at}
                    for r in s.scalars(select(ProvisionStep).where(ProvisionStep.job_id == job_id).order_by(ProvisionStep.seq))]}

    def list_jobs(self, node_id=None, limit=100):
        with self.session_factory() as s:
            query = select(ProvisionJob).order_by(ProvisionJob.id.desc()).limit(limit)
            if node_id is not None:
                query = query.where(ProvisionJob.node_id == node_id)
            return [{"id": j.id, "node_id": j.node_id, "state": j.state, "error": j.error,
                     "created_at": j.created_at, "started_at": j.started_at, "finished_at": j.finished_at} for j in s.scalars(query)]

    def recover_interrupted(self):
        with self.session_factory.begin() as s:
            jobs = list(s.scalars(select(ProvisionJob).where(ProvisionJob.state.in_(("queued", "running")))))
            for job in jobs:
                job.state, job.error, job.finished_at = "failed", "interrupted by restart", now_utc()
