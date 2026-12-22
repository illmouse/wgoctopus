"""Persisted, restart-safe host provisioning jobs."""
import asyncio
import hashlib
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

import asyncssh
from sqlalchemy import select, update

from . import node_identity, ssh_identity, ssh_keys
from .models import (
    Event,
    Node,
    NodeIdentity,
    ProvisionCandidate,
    ProvisionCleanupIntent,
    ProvisionHandoff,
    ProvisionJob,
    ProvisionStep,
    now_utc,
)


class ProvisionError(Exception):
    """Safe-to-persist provisioning failure."""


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
    def __init__(self, conn, use_sudo=False, crypto=None, *, session_factory=None, node=None, approval=None):
        self.conn, self.use_sudo = conn, use_sudo
        self.crypto = crypto
        self.session_factory, self.node, self.approval = session_factory, node, approval

    async def run(self, cmd, *, stdin=None, stdin_path=None, timeout=120, check=True):
        try:
            current = (self.session_factory is not None and self.node is not None and
                       isinstance(self.approval, ssh_identity.ApprovedIdentitySnapshot) and
                       ssh_identity.recheck_approved_identity(self.session_factory, self.node, self.approval))
        except Exception as exc:
            if self.conn is not None:
                self.conn.abort()
            raise ProvisionError("unable to verify approved node identity") from exc
        if not current:
            if self.conn is not None:
                self.conn.abort()
            raise ProvisionError("approved current node identity is required")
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
        rc = result.exit_status if result.exit_status is not None else 255
        if check and rc:
            raise ProvisionError(f"command failed (rc={rc}): {err[-500:]}")
        return ExecResult(rc, out, err)

    async def close(self):
        self.conn.close()
        await self.conn.wait_closed()

    async def verify_management(self, node, settings):
        try:
            current = (self.session_factory is not None and self.node is not None and
                       isinstance(self.approval, ssh_identity.ApprovedIdentitySnapshot) and
                       (node.id, node.ssh_host, node.ssh_port) ==
                       (self.node.id, self.node.ssh_host, self.node.ssh_port) ==
                       (self.approval.node_id, self.approval.raw_host, self.approval.port) and
                       ssh_identity.recheck_approved_identity(self.session_factory, node, self.approval))
        except Exception as exc:
            raise ProvisionError('unable to verify approved node identity') from exc
        if not current:
            raise ProvisionError('approved current node identity is required')
        key = asyncssh.import_private_key(self.crypto.decrypt(node.ssh_private_key_enc))
        options = _keyonly_options()
        options.pop('config')
        try:
            conn = await ssh_identity.connect_approved(
                self.session_factory, node, self.approval, username=node.ssh_user,
                client_keys=[key], connect_timeout=settings.ssh_connect_timeout, **options)
        except ValueError as exc:
            raise ProvisionError('approved current node identity is required') from exc
        try:
            result = await conn.run("sudo -n true", check=False)
            if result.exit_status:
                raise ProvisionError("management SSH key lacks passwordless sudo")
        finally:
            conn.close()
            await conn.wait_closed()


async def open_executor(node, settings, crypto=None, session_factory=None, *, bootstrap_auth_policy="mixed",
                        expected_approval=None):
    approval = ssh_identity.load_approved_identity(session_factory, node)
    if expected_approval is not None and approval != expected_approval:
        raise ProvisionError("recorded cleanup approval changed; manual recovery required")
    if expected_approval is not None:
        approval = expected_approval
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
        kwargs.pop("config")
    conn = await ssh_identity.connect_approved(session_factory, node, approval, username=node.ssh_user,
        client_keys=client_keys, password=(crypto.decrypt(password_enc) if password_enc and not kwargs else None),
        connect_timeout=settings.ssh_connect_timeout, **kwargs)
    executor = SshExecutor(conn, node.ssh_user != "root", crypto,
                           session_factory=session_factory, node=node, approval=approval)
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
        self._lines.append(redact(str(msg), self.secrets))


@dataclass
class Step:
    name: str
    fn: object


def redact(text, secrets):
    for secret in secrets:
        if secret and len(secret) >= 6:
            text = text.replace(secret, "***")
    return text


OPTION_TYPES = {"mgmt_user": str, "image": str, "image_archive": str, "force_image": bool, "pull_server": str,
                "pull_host_key": str, "health_attempts": int, "health_interval": (int, float), "auto": bool,
                "login_user": str, "harden": bool, "delivery_mode": str, "agent_image_id": str,
                "image_digest": str, "expected_image_id": str, "agent_version": str, "bootstrap_auth_policy": str}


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


def validate_completed_handoff(session, node_id, snapshot, crypto):
    from .provision_bootstrap_cleanup import CleanupRefused
    from .provision_cleanup_intent import _recovery_plan

    node = session.scalar(select(Node).where(Node.id == node_id).with_for_update())
    if node is None or any(getattr(node, field) != snapshot[field] for field in (
            "ssh_host", "ssh_port", "ssh_user", "ssh_private_key_enc", "ssh_public_key",
            "ssh_key_id", "ssh_password_enc", "mgmt_mode")):
        raise ProvisionError("node identity changed during provisioning; retry after resolving drift")
    try:
        ssh_identity.load_approved_identity_in_session(session, node)
        session.scalar(select(ProvisionHandoff).where(ProvisionHandoff.node_id == node_id).with_for_update())
        intent = session.scalar(select(ProvisionCleanupIntent).where(
            ProvisionCleanupIntent.node_id == node_id).with_for_update())
        if intent is None or not intent.recovery_payload_enc or len(intent.recovery_payload_enc) > 220000:
            raise ValueError
        _recovery_plan(session, crypto, intent, intent.recovery_payload_enc, status="completed")
    except (ValueError, TypeError, RuntimeError, CleanupRefused) as exc:
        raise ProvisionError("completed handoff identity cannot be verified; manual reconciliation required") from exc


class ProvisionRunner:
    def __init__(self, session_factory, crypto, settings, executor_factory=open_executor, steps=None):
        self.session_factory, self.crypto, self.settings = session_factory, crypto, settings
        if steps is None:
            from .provision_steps import STEPS
            steps = STEPS
        self.executor_factory, self.steps = executor_factory, list(steps)
        self.is_protected = lambda node: bool(getattr(node, "protected", False))
        self._tasks = {}

    def prepare_candidate(self, node_id, username, executor, expected_node=None):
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
            if pending is None:
                stored_key = (asyncssh.import_private_key(self.crypto.decrypt(node.ssh_private_key_enc))
                              if node.ssh_private_key_enc else None)
                bootstrap_is_stored = bool(stored_key and
                    getattr(executor, "bootstrap_auth_method", None) == "publickey" and
                    executor.bootstrap_public_key and stored_key.export_public_key().decode().split()[:2]
                    == executor.bootstrap_public_key.split()[:2])
                if node.ssh_private_key_enc and not bootstrap_is_stored:
                    private_key = self.crypto.decrypt(node.ssh_private_key_enc)
                else:
                    private_key = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
                key = asyncssh.import_private_key(private_key)
                public_key = key.export_public_key().decode().strip()
                if node.ssh_private_key_enc and not bootstrap_is_stored and (not node.ssh_public_key or
                        node.ssh_public_key.split()[:2] != public_key.split()[:2]):
                    raise ProvisionError("stored management SSH identity differs; resolve identity drift")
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

    def create_job(self, node_id, options=None, confirm_protected=False):
        with self.session_factory.begin() as s:
            if s.bind.dialect.name == "sqlite":
                s.connection().exec_driver_sql("BEGIN IMMEDIATE")
            node = s.scalar(select(Node).where(Node.id == node_id).with_for_update())
            if node is None:
                raise ProvisionError("node not found")
            if self.is_protected(node) and not confirm_protected:
                raise ProvisionError("confirmation required")
            active = s.scalar(select(ProvisionJob).where(ProvisionJob.node_id == node_id,
                ProvisionJob.state.in_(("queued", "running"))).limit(1))
            if active:
                raise ProvisionError("provisioning already in progress")
            job = ProvisionJob(node_id=node_id, state="queued", options=options or {})
            s.add(job)
            s.flush()
            s.add_all(ProvisionStep(job_id=job.id, seq=i, name=step.name, state="pending") for i, step in enumerate(self.steps))
            job_id = job.id
        return job_id

    async def run_job(self, job_id):
        executor, token = None, ""
        with self.session_factory.begin() as s:
            if s.bind.dialect.name == "sqlite":
                s.connection().exec_driver_sql("BEGIN IMMEDIATE")
            node_id = s.scalar(select(ProvisionJob.node_id).where(ProvisionJob.id == job_id))
            if node_id is None:
                return
            s.scalar(select(Node).where(Node.id == node_id).with_for_update())
            active = s.scalar(select(ProvisionJob.id).where(ProvisionJob.node_id == node_id,
                ProvisionJob.id != job_id, ProvisionJob.state == "running").limit(1))
            if active:
                return
            claimed = s.execute(update(ProvisionJob).where(ProvisionJob.id == job_id,
                ProvisionJob.state == "queued").values(state="running", started_at=now_utc()))
            if claimed.rowcount != 1:
                return
            job = s.get(ProvisionJob, job_id)
            node = s.get(Node, job.node_id)
            snapshot = {k: getattr(node, k) for k in ("id", "name", "kind", "ssh_host", "ssh_port", "ssh_user", "mgmt_mode", "agent_port", "agent_token_enc", "ssh_private_key_enc", "ssh_public_key", "wan_interface", "hop_ip", "ssh_password_enc", "ssh_key_id")}
            options = dict(job.options or {})
            checkpoint = s.get(ProvisionHandoff, node.id)
            recovering = bool(checkpoint and checkpoint.status == "pending")
            completed_handoff = bool(checkpoint and checkpoint.status == "completed")
            manual_handoff = bool(checkpoint and checkpoint.status == "manual_action")
            node_po = dict(node.provision_options or {})
            stored_ssh_user = node.ssh_user
            login = None if node.ssh_private_key_enc else (options.get("login_user") or node_po.get("login_user"))
            if login:
                snapshot["ssh_user"] = login
        subject = snapshot["name"]
        self._event("provision.started", subject, {"job_id": job_id})
        try:
            if manual_handoff:
                raise ProvisionError("manual handoff identity cannot be verified; manual reconciliation required")
            if completed_handoff:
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
            recovery_approval = None
            if recovering:
                from .provision_cleanup_intent import load_cleanup_recovery
                with self.session_factory() as s:
                    existing_intent = s.get(ProvisionCleanupIntent, node_id)
                    intent_key = existing_intent.intent_key if existing_intent else None
                if intent_key:
                    recovery_approval = load_cleanup_recovery(
                        self.session_factory, self.crypto, node_id, intent_key).approval
            connection = (self.executor_factory(node_obj, self.settings, self.crypto, self.session_factory,
                            bootstrap_auth_policy=options.get("bootstrap_auth_policy", "mixed"),
                            expected_approval=recovery_approval)
                        if self.executor_factory is open_executor
                        else self.executor_factory(node_obj, self.settings))
            if asyncio.iscoroutine(connection) or isinstance(connection, asyncio.Future):
                executor = await connection
            else:
                executor = connection
            def commit_handoff(username, private_key, public_key, approval):
                encrypted = self.crypto.encrypt(private_key)
                with self.session_factory.begin() as s:
                    if s.bind.dialect.name == "sqlite":
                        s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                    row = s.scalar(select(Node).where(Node.id == snapshot["id"]).with_for_update())
                    identity = s.scalar(select(NodeIdentity).where(
                        NodeIdentity.node_id == snapshot["id"]).with_for_update())
                    try:
                        canonical_host = node_identity.canonical_host(row.ssh_host) if row else None
                    except ValueError:
                        canonical_host = None
                    if (not isinstance(approval, ssh_identity.ApprovedIdentitySnapshot) or
                            not approval.public_key or
                            approval != getattr(executor, "approval", None) or
                            row is None or identity is None or approval.node_id != row.id or
                            (row.ssh_host, row.ssh_port) != (approval.raw_host, approval.port) or
                            canonical_host != approval.canonical_host or
                            identity.revision != approval.revision or
                            (identity.trusted_host, identity.trusted_port, identity.trusted_key) !=
                            (approval.canonical_host, approval.port, approval.public_key) or
                            (identity.observed_host, identity.observed_port, identity.observed_key) !=
                            (approval.canonical_host, approval.port, approval.public_key)):
                        raise ProvisionError("approved node identity changed before handoff")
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
                            harden_opt_in=options.get("harden") is True)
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

            extra = {}
            if snapshot.get("ssh_private_key_enc"):
                extra["ssh_private_key"] = self.crypto.decrypt(snapshot["ssh_private_key_enc"])
            if snapshot.get("ssh_password_enc"):
                extra["ssh_password"] = self.crypto.decrypt(snapshot["ssh_password_enc"])
            ctx = StepContext(node_obj, self.settings, executor, options, token,
                              [token, extra.get("ssh_private_key", ""), extra.get("ssh_password", "")], extra,
                              commit_handoff=commit_handoff, crypto_encrypt=self.crypto.encrypt,
                              prepare_candidate=lambda name: self.prepare_candidate(snapshot["id"], name, executor, expected_node),
                              session_factory=self.session_factory)
            if options.get("harden") is True:
                from .provision_cleanup_transport import CleanupTransport
                ctx.cleanup_transport = CleanupTransport(self.session_factory, self.crypto,
                                                         self.settings, executor, job_id)
            from .provision_steps import harden, mgmt_user
            if recovering and options.get("harden") is not True:
                raise ProvisionError("pending cleanup requires explicit harden opt-in")
            if not recovering and not completed_handoff and any(step.fn is mgmt_user for step in self.steps):
                name = options.get("mgmt_user", "wgoctopus")
                if name == "root" or not name.replace("-", "").replace("_", "").isalnum() or len(name) > 32:
                    raise ProvisionError("invalid mgmt_user")
                private, public = ctx.prepare_candidate(name)
                ctx.extra["pending_candidate"] = (private, public)
                ctx.secrets.append(private)
            for seq, step in enumerate(self.steps):
                if completed_handoff:
                    with self.session_factory.begin() as s:
                        if s.bind.dialect.name == "sqlite":
                            s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                        validate_completed_handoff(s, node_id, snapshot, self.crypto)
                with self.session_factory.begin() as s:
                    row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                    row.state, row.started_at, row.log = "running", now_utc(), ""
                try:
                    skip = ((recovering and step.fn is not harden) or
                            (completed_handoff and step.fn in (mgmt_user, harden)))
                    outcome = "skipped" if skip else await step.fn(ctx)
                    state = "skipped" if outcome == "skipped" else "ok"
                except asyncio.CancelledError:
                    ctx.log("cancelled")
                    with self.session_factory.begin() as s:
                        row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                        row.state, row.log, row.finished_at = "failed", "\n".join(ctx._lines), now_utc()
                    raise
                except Exception as exc:  # noqa: BLE001
                    msg = redact(str(exc)[:500], ctx.secrets)
                    ctx.log(msg)
                    with self.session_factory.begin() as s:
                        row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                        row.state, row.log, row.finished_at = "failed", "\n".join(ctx._lines), now_utc()
                        job = s.get(ProvisionJob, job_id)
                        job.state, job.error, job.finished_at = "failed", msg, now_utc()
                    self._event("provision.failed", subject, {"job_id": job_id})
                    return
                with self.session_factory.begin() as s:
                    row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                    row.state, row.log, row.finished_at = state, "\n".join(ctx._lines), now_utc()
            with self.session_factory.begin() as s:
                if completed_handoff:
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
                self._event("agent.updated", subject, {
                    "version": ctx.extra.get("agent_version", "unknown"),
                    "image_id": ctx.extra.get("agent_image_id", "unknown"),
                })
            self._event("provision.succeeded", subject, {"job_id": job_id})
        except asyncio.CancelledError:
            with self.session_factory.begin() as s:
                job = s.get(ProvisionJob, job_id)
                if job:
                    job.state, job.error, job.finished_at = "cancelled", "cancelled", now_utc()
            self._event("provision.failed", subject, {"job_id": job_id})
            raise
        except Exception as exc:  # noqa: BLE001
            msg = (redact(str(exc)[:500], [token]) if isinstance(exc, ProvisionError)
                   else f"provisioning failed ({type(exc).__name__})")
            with self.session_factory.begin() as s:
                job = s.get(ProvisionJob, job_id)
                if job:
                    job.state, job.error, job.finished_at = "failed", msg, now_utc()
            self._event("provision.failed", subject, {"job_id": job_id})
        finally:
            if executor:
                await executor.close()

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

    def run_in_background(self, job_id):
        task = asyncio.create_task(self.run_job(job_id))
        self._tasks[job_id] = task
        task.add_done_callback(lambda _: self._tasks.pop(job_id, None))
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
        """Start jobs for nodes flagged auto that never succeeded; protected nodes are skipped."""
        started = []
        with self.session_factory() as s:
            nodes = [(n.id, dict(n.provision_options or {})) for n in s.scalars(select(Node)) if
                     (n.provision_options or {}).get("auto") and not n.protected and n.enabled]
            done = set(s.scalars(select(ProvisionJob.node_id).where(ProvisionJob.state == "succeeded")))
        for node_id, options in nodes:
            if node_id in done:
                continue
            try:
                job_id = self.create_job(node_id, {k: v for k, v in options.items() if k != "auto"})
            except ProvisionError:
                continue
            self.run_in_background(job_id)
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
            jobs = list(s.scalars(select(ProvisionJob).where(ProvisionJob.state == "running")))
            for job in jobs:
                job.state, job.error, job.finished_at = "failed", "interrupted by restart", now_utc()
