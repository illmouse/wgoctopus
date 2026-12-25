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
from sqlalchemy import or_, select, update

from . import ssh_identity, ssh_keys
from .models import (
    Event,
    Node,
    NodeAddress,
    NodeIdentity,
    ProvisionCandidate,
    ProvisionCleanupIntent,
    ProvisionHandoff,
    ProvisionJob,
    ProvisionStep,
    now_utc,
)


def checkpoint_context(session, node, settings, options=None):
    identity = session.get(NodeIdentity, node.id)
    addresses = session.scalars(select(NodeAddress).where(
        NodeAddress.node_id == node.id).order_by(NodeAddress.address)).all()
    context = {
        'node': {key: getattr(node, key) for key in (
            'name', 'kind', 'ssh_host', 'ssh_port', 'mgmt_mode', 'agent_port',
            'agent_token_enc', 'wan_interface', 'hop_ip')},
        'identity': {key: getattr(identity, key) if identity else None for key in (
            'trusted_host', 'trusted_port', 'trusted_key')},
        'addresses': [{key: getattr(address, key) for key in (
            'address', 'prefix_len', 'interface', 'mode', 'gateway', 'source')}
            for address in addresses],
        'settings': {key: getattr(settings, key, None) for key in (
            'agent_image', 'agent_delivery_mode', 'fail2ban_ignoreip')},
    }
    if options is not None:
        context['settings']['agent_image'] = options.get('image') or context['settings']['agent_image']
        context['settings']['agent_delivery_mode'] = options.get('delivery_mode') or (
            'push' if options.get('image_archive') else context['settings']['agent_delivery_mode'])
    return hashlib.sha256(json.dumps(context, sort_keys=True, default=str).encode()).hexdigest()


def retry_context_options(session, node, settings, parent):
    # Older checkpoints hashed global defaults even when the job overrode them.
    options = parent.options or {}
    if parent.checkpoint_context == checkpoint_context(session, node, settings, options):
        return options
    if parent.checkpoint_context == checkpoint_context(session, node, settings):
        return None
    raise ProvisionError("provisioning inputs changed or are unavailable")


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
        rc = result.exit_status if result.exit_status is not None else 255
        if check and rc:
            raise ProvisionError(f"command failed (rc={rc}): {err[-500:]}")
        return ExecResult(rc, out, err)

    async def close(self):
        self.conn.close()
        await self.conn.wait_closed()

    async def verify_management(self, node, settings):
        if getattr(self, 'approved_host_fingerprint', None):
            executor = await open_pinned_management_executor(
                node, settings, self.crypto, self.approved_host_fingerprint)
            try:
                result = await executor.conn.run("sudo -n true", check=False)
                if result.exit_status:
                    raise ProvisionError("management SSH key lacks passwordless sudo")
            finally:
                await executor.close()
            return
        key = asyncssh.import_private_key(self.crypto.decrypt(node.ssh_private_key_enc))
        options = _keyonly_options()
        options.pop("config")
        conn = await ssh_identity.connect_approved(self.session_factory, node, self.identity,
            username=node.ssh_user, client_keys=[key],
            connect_timeout=settings.ssh_connect_timeout, **options)
        try:
            result = await conn.run("sudo -n true", check=False)
            if result.exit_status:
                raise ProvisionError("management SSH key lacks passwordless sudo")
        finally:
            conn.close()
            await conn.wait_closed()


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
                "image_digest": str, "expected_image_id": str, "agent_version": str, "bootstrap_auth_policy": str,
                "approved_host_fingerprint": str, "legacy_recovery_job_id": int}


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
    if options.get("legacy_recovery_job_id") is not None and options["legacy_recovery_job_id"] < 1:
        raise ProvisionError("legacy_recovery_job_id must be positive")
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
    intent = session.get(ProvisionCleanupIntent, node_id)
    try:
        if intent is None or not intent.recovery_payload_enc or len(intent.recovery_payload_enc) > 220000:
            raise ValueError
        _recovery_plan(session, crypto, intent, crypto.decrypt(intent.recovery_payload_enc), status="completed")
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

    async def manual_action_preflight(self, node_id, approved_host_fingerprint):
        from .provision_manual_preflight import manual_action_preflight
        return await manual_action_preflight(
            self.session_factory, self.crypto, self.settings, node_id, approved_host_fingerprint)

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

    def validate_retry(self, s, node, parent_id, options=None):
        from types import SimpleNamespace

        from .provision_checkpoint import CheckpointError, restore_checkpoints

        parent = s.get(ProvisionJob, parent_id)
        if parent is None or parent.node_id != node.id:
            raise ProvisionError("retry job not found for node")
        if parent.state not in ("failed", "cancelled"):
            raise ProvisionError("retry requires a failed or cancelled job")
        if options is not None and any(
                key not in (parent.options or {}) or parent.options[key] != value
                for key, value in options.items()):
            raise ProvisionError("retry options differ from original job")
        if not parent.checkpoint_context:
            raise ProvisionError("provisioning inputs changed or are unavailable")
        retry_context_options(s, node, self.settings, parent)
        newer = s.scalars(select(ProvisionJob).where(
            ProvisionJob.node_id == node.id, ProvisionJob.id > parent.id)).all()
        if any(not (item.preflight_no_effect and item.state in ("failed", "cancelled")) for item in newer):
            raise ProvisionError("retry lineage has newer activity")
        handoff = s.get(ProvisionHandoff, node.id)
        current, seen, lineage = parent, set(), []
        while current is not None and current.id not in seen:
            seen.add(current.id)
            lineage.append(current)
            if handoff and (current.id == handoff.origin_job_id or
                    handoff.status == "completed" and current.run_kind == "fresh"
                    and handoff.origin_job_id is not None and current.id > handoff.origin_job_id):
                break
            if current.run_kind != "retry" or current.node_id != node.id:
                current = None
                break
            current = s.get(ProvisionJob, current.retry_of_job_id) if current.retry_of_job_id else None
        else:
            current = None
        if not handoff or handoff.status not in ("pending", "completed") or not current:
            raise ProvisionError("retry lineage does not match current handoff")
        if handoff.status == "pending":
            cleanup_not_started = all(
                len(rows := s.scalars(select(ProvisionStep).where(
                    ProvisionStep.job_id == ancestor.id,
                    ProvisionStep.name == "host security")).all()) == 1
                and rows[0].state == "pending" and rows[0].started_at is None
                for ancestor in lineage)
            intent = s.get(ProvisionCleanupIntent, node.id)
            if intent is None and not cleanup_not_started:
                raise ProvisionError("cleanup recovery context unavailable")
            if intent is not None:
                if not intent.recovery_payload_enc or len(intent.recovery_payload_enc) > 220000:
                    raise ProvisionError("cleanup recovery context unavailable")
                from .provision_cleanup_intent import _recovery_plan
                try:
                    _recovery_plan(s, self.crypto, intent, self.crypto.decrypt(intent.recovery_payload_enc))
                except (ValueError, TypeError, RuntimeError):
                    raise ProvisionError("cleanup recovery context unavailable; manual reconciliation required") from None
        target = [ProvisionStep(seq=i, name=step.name, state="pending", log="")
                  for i, step in enumerate(self.steps)]
        candidate = SimpleNamespace(id=None, node_id=node.id, run_kind="retry",
            retry_of_job_id=parent.id, state="queued", options=parent.options,
            checkpoint_context=parent.checkpoint_context)
        try:
            outputs = restore_checkpoints(s, None, job_override=candidate, target_override=target)
        except CheckpointError as exc:
            raise ProvisionError(str(exc)) from exc
        copied = {step.name: step for step in target if step.state in ("ok", "skipped")}
        if ("detect" in copied and not {"distro", "codename", "arch"} <= outputs.keys()
                or "agent image" in copied and (any(not outputs.get(k) for k in
                    ("image", "agent_image_id", "agent_version", "image_id"))
                    or outputs.get("image") != (parent.options or {}).get("image")
                    or outputs.get("agent_image_id") != outputs.get("image_id")
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", outputs.get("image_id", "")))
                or "node key" in copied and copied["node key"].state == "ok"
                and "pull_public_key" not in outputs):
            raise ProvisionError("missing required checkpoint outputs")
        return dict(parent.options or {})

    def create_job(self, node_id, options=None, confirm_protected=False, retry_of_job_id=None, preference_options=None, ssh_password_enc=None, update_password=False,
                   ui_inherit=False, ui_agent_update=False, audit_event=None, fence=None):
        with self.session_factory.begin() as s:
            if s.bind.dialect.name == "sqlite":
                s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                s.connection().info["node_fence_immediate"] = s.connection().get_transaction()
            if fence is not None:
                from .node_fence import NodeFence, verify_node_fence
                if (not isinstance(fence, NodeFence) or fence.node_id != str(node_id)
                        or not verify_node_fence(s.connection(), fence)):
                    raise ProvisionError("provisioning node fence is invalid or no longer live")
            node = s.scalar(select(Node).where(Node.id == node_id).with_for_update())
            if node is None:
                raise ProvisionError("node not found")
            if self.is_protected(node) and not confirm_protected:
                raise ProvisionError("confirmation required")
            active = s.scalar(select(ProvisionJob).where(ProvisionJob.node_id == node_id,
                ProvisionJob.state.in_(("queued", "running"))).limit(1))
            if active:
                raise ProvisionError("provisioning already in progress")
            if s.scalar(select(ProvisionJob.id).where(
                    ProvisionJob.node_id == node_id, ProvisionJob.network_mutation_intent.is_not(None)).limit(1)):
                raise ProvisionError("network mutation requires operator recovery before provisioning")
            from .provision_legacy_mutation import ambiguous_legacy_mutation
            if ambiguous_legacy_mutation(s, node_id):
                raise ProvisionError("legacy mutation outcome is ambiguous; reconcile manually")
            handoff = s.get(ProvisionHandoff, node_id)
            if retry_of_job_id is None and handoff and handoff.status == "pending":
                raise ProvisionError("unfinished handoff requires a retry of the latest failed or cancelled job")
            if (options or {}).get("legacy_recovery_job_id") and retry_of_job_id is not None:
                raise ProvisionError("legacy recovery cannot be combined with retry")
            if retry_of_job_id is not None:
                if preference_options is not None or update_password:
                    raise ProvisionError("retry cannot change node preferences or credentials")
                options = self.validate_retry(s, node, retry_of_job_id, options)
            if ui_inherit and retry_of_job_id is None:
                from . import agent_images
                inherited = {key: value for key, value in (node.provision_options or {}).items()
                             if key not in ("auto", "approved_host_fingerprint")}
                inherited.update(options or {})
                if ui_agent_update:
                    inherited.update(force_image=True, agent_update=True)
                else:
                    inherited = validate_options(inherited)
                options = agent_images.resolve_delivery_options(s, inherited, self.settings)
                if not ui_agent_update:
                    preference_options = {key: value for key, value in options.items()
                                          if key in {"delivery_mode", "agent_image_id"}}
            if (preference_options is not None
                    and handoff and handoff.status == "manual_action"
                    and not (options or {}).get("approved_host_fingerprint")):
                # This job will fail manual-handoff validation; keep the saved preferences.
                preference_options = None
            if preference_options is not None:
                node.provision_options = {**(node.provision_options or {}), **preference_options}
            if update_password:
                node.ssh_password_enc = ssh_password_enc
            if retry_of_job_id is None and not (options or {}).get("legacy_recovery_job_id"):
                options = dict(options or {})
                if (not node.ssh_private_key_enc and not options.get("login_user")
                        and (node.provision_options or {}).get("login_user")):
                    options["login_user"] = node.provision_options["login_user"]
                if not options.get("image") and getattr(self.settings, "agent_image", None):
                    options["image"] = self.settings.agent_image
                if not options.get("delivery_mode") and getattr(self.settings, "agent_delivery_mode", None):
                    options["delivery_mode"] = ("push" if options.get("image_archive")
                                                else self.settings.agent_delivery_mode)
            job = ProvisionJob(node_id=node_id, state="queued", options=options or {},
                               run_kind=("legacy_recovery" if (options or {}).get("legacy_recovery_job_id") else
                                         "retry" if retry_of_job_id is not None else "fresh"),
                               retry_of_job_id=retry_of_job_id,
                               fence_owner=fence.owner if fence is not None else None,
                               fence_generation=fence.generation if fence is not None else None)
            s.add(job)
            s.flush()
            s.add_all(ProvisionStep(job_id=job.id, seq=i, name=step.name, state="pending") for i, step in enumerate(self.steps))
            job_id = job.id
            if audit_event is not None:
                from . import service
                service._event(s, audit_event, str(node_id), {"job_id": job_id})
        return job_id

    async def run_job(self, job_id):
        executor, token = None, ""
        restored, checkpoint_error, retry = {}, None, False
        cleanup_not_started = False
        legacy_evidence = None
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
            job = s.scalar(select(ProvisionJob).where(ProvisionJob.id == job_id).with_for_update())
            if job.state != "queued":
                return
            if job.fence_owner is not None or job.fence_generation is not None:
                raise ProvisionError("fenced provisioning jobs are not supported")
            if s.scalar(select(ProvisionJob.id).where(
                    ProvisionJob.node_id == node_id, ProvisionJob.network_mutation_intent.is_not(None)).limit(1)):
                job.state = "failed"
                job.preflight_no_effect = True
                job.error = "network mutation requires operator recovery before provisioning"
                job.finished_at = now_utc()
                s.add(Event(kind="provision.failed", subject=str(node_id), data={"job_id": job_id}))
                return
            from .provision_legacy_mutation import ambiguous_legacy_mutation
            if ambiguous_legacy_mutation(s, node_id):
                job.state = "failed"
                if job.preflight_no_effect is not False:
                    own_steps = s.scalars(select(ProvisionStep).where(ProvisionStep.job_id == job_id)).all()
                    job.preflight_no_effect = not any(
                        isinstance(row.outputs, dict) and (
                            row.outputs.get("legacy_mutation_intent") is not None
                            or row.outputs.get("legacy_key_intent")) for row in own_steps)
                job.error = "legacy mutation outcome is ambiguous; reconcile manually"
                job.finished_at = now_utc()
                s.add(Event(kind="provision.failed", subject=str(node_id), data={"job_id": job_id}))
                return
            node = s.get(Node, node_id)
            retry = job.run_kind == "retry" or job.retry_of_job_id is not None
            handoff = s.get(ProvisionHandoff, node_id)
            if not retry and handoff and handoff.status == "pending":
                job.state = "failed"
                job.preflight_no_effect = True
                job.error = "unfinished handoff requires a retry of the latest failed or cancelled job"
                job.finished_at = now_utc()
                s.add(Event(kind="provision.failed", subject=node.name, data={"job_id": job_id}))
                return
            legacy_recovery = bool((job.options or {}).get("legacy_recovery_job_id"))
            if legacy_recovery:
                from .provision_legacy_recovery import recovery_evidence
                try:
                    legacy_evidence = recovery_evidence(s, job, [step.name for step in self.steps])
                except ProvisionError as exc:
                    checkpoint_error = str(exc)
            context_options = job.options or {}
            if retry:
                parent = s.get(ProvisionJob, job.retry_of_job_id) if job.retry_of_job_id else None
                try:
                    if not parent or not parent.checkpoint_context:
                        raise ProvisionError("provisioning inputs changed or are unavailable")
                    context_options = retry_context_options(s, node, self.settings, parent)
                except ProvisionError as exc:
                    checkpoint_error = str(exc)
            context_hash = checkpoint_context(s, node, self.settings, context_options)
            if not retry:
                job.checkpoint_context = context_hash
            if retry:
                from .provision_checkpoint import CheckpointError, restore_checkpoints
                try:
                    with s.begin_nested():
                        parent = s.scalar(select(ProvisionJob).where(
                            ProvisionJob.id == job.retry_of_job_id).with_for_update())
                        job.checkpoint_context = parent.checkpoint_context if parent else None
                        if not parent or not parent.checkpoint_context or parent.checkpoint_context != context_hash:
                            raise CheckpointError("provisioning inputs changed or are unavailable")
                        handoff = s.get(ProvisionHandoff, node_id)
                        current = s.get(ProvisionJob, job.retry_of_job_id) if job.retry_of_job_id else None
                        seen = set()
                        lineage = []
                        while current is not None and current.id not in seen:
                            seen.add(current.id)
                            lineage.append(current)
                            if (handoff and handoff.status == "completed" and current.node_id == node_id
                                    and current.run_kind == "fresh" and current.retry_of_job_id is None
                                    and handoff.origin_job_id is not None and current.id > handoff.origin_job_id):
                                break
                            if handoff and current.id == handoff.origin_job_id:
                                break
                            if current.run_kind != "retry" or current.node_id != node_id:
                                current = None
                                break
                            current = s.get(ProvisionJob, current.retry_of_job_id) if current.retry_of_job_id else None
                        else:
                            current = None
                        newer = s.scalar(select(ProvisionJob.id).where(
                            ProvisionJob.node_id == node_id, ProvisionJob.id > job.retry_of_job_id,
                            ProvisionJob.id != job_id,
                            or_(ProvisionJob.preflight_no_effect.is_not(True),
                                ProvisionJob.state.not_in(("failed", "cancelled")))).limit(1)) if job.retry_of_job_id else True
                        if (not handoff or handoff.status not in ("pending", "completed")
                                or not current or current.node_id != node_id or newer):
                            raise CheckpointError("retry lineage does not match current handoff")
                        cleanup_not_started = handoff.status == "pending" and all(
                            len(rows := s.scalars(select(ProvisionStep).where(
                                ProvisionStep.job_id == ancestor.id,
                                ProvisionStep.name == "host security")).all()) == 1
                            and rows[0].state == "pending" and rows[0].started_at is None
                            for ancestor in lineage)
                        names = s.scalars(select(ProvisionStep.name).where(
                            ProvisionStep.job_id == job_id).order_by(ProvisionStep.seq)).all()
                        if names != [step.name for step in self.steps]:
                            raise CheckpointError("runner step ordering changed")
                        restored = restore_checkpoints(s, job_id)
                        copied = {row.name: row for row in s.scalars(select(ProvisionStep).where(
                            ProvisionStep.job_id == job_id)).all() if row.state in ("ok", "skipped")}
                        if ("detect" in copied and not {"distro", "codename", "arch"} <= restored.keys()
                                or "agent image" in copied and any(not restored.get(key) for key in
                                    ("image", "agent_image_id", "agent_version", "image_id"))
                                or "agent image" in copied and (restored.get("image") != (parent.options or {}).get("image")
                                    or restored.get("agent_image_id") != restored.get("image_id")
                                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", restored.get("image_id", "")))
                                or "node key" in copied and copied["node key"].state == "ok"
                                and "pull_public_key" not in restored):
                            raise CheckpointError("missing required checkpoint outputs")
                except CheckpointError as exc:
                    checkpoint_error, restored = str(exc), {}
            if checkpoint_error:
                job.preflight_no_effect = True
            claimed = s.execute(update(ProvisionJob).where(ProvisionJob.id == job_id,
                ProvisionJob.state == "queued").values(state="running", started_at=now_utc()))
            if claimed.rowcount != 1:
                return
            job = s.get(ProvisionJob, job_id)
            node = s.get(Node, job.node_id)
            snapshot = {k: getattr(node, k) for k in ("id", "name", "kind", "ssh_host", "ssh_port", "ssh_user", "mgmt_mode", "agent_port", "agent_token_enc", "ssh_private_key_enc", "ssh_public_key", "wan_interface", "hop_ip", "ssh_password_enc", "ssh_key_id", "pull_public_key")}
            options = dict(job.options or {})
            checkpoint = s.get(ProvisionHandoff, node.id)
            recovering = bool(checkpoint and checkpoint.status == "pending")
            completed_handoff = bool(checkpoint and checkpoint.status == "completed")
            manual_handoff = bool(checkpoint and checkpoint.status == "manual_action")
            node_po = dict(node.provision_options or {})
            stored_ssh_user = node.ssh_user
            login = None if node.ssh_private_key_enc else options.get("login_user")
            if login is None and job.run_kind != "retry":
                login = node_po.get("login_user")
            if login:
                snapshot["ssh_user"] = login
        subject = snapshot["name"]
        self._event("provision.started", subject, {"job_id": job_id})
        preflight_no_effect = True
        try:
            if checkpoint_error:
                raise ProvisionError(f"checkpoint reuse refused: {checkpoint_error}")
            if legacy_recovery and not manual_handoff:
                raise ProvisionError("legacy recovery requires a manual handoff")
            if manual_handoff and not legacy_recovery and options.get("approved_host_fingerprint"):
                with self.session_factory() as s:
                    handoff = s.get(ProvisionHandoff, node_id)
                    legacy_job = s.scalar(select(ProvisionJob.id).where(
                        ProvisionJob.node_id == node_id, ProvisionJob.id != job_id,
                        ProvisionJob.run_kind.is_(None)).limit(1))
                    if handoff.origin_job_id is None and legacy_job is not None:
                        raise ProvisionError("unlinked legacy handoff requires explicit legacy recovery; ordinary provisioning could replay completed actions")
            if manual_handoff:
                if not options.get("approved_host_fingerprint"):
                    raise ProvisionError("manual handoff requires reconciliation; approved SSH host key fingerprint is required; bootstrap cleanup remains incomplete")
                from .provision_manual_preflight import _snapshot, verify_manual_handoff
                with self.session_factory() as s:
                    manual_snapshot = _snapshot(s, node_id)
                if tuple(snapshot[k] for k in ("ssh_host", "ssh_port", "ssh_user",
                        "ssh_private_key_enc", "ssh_public_key", "agent_port")) != manual_snapshot[0]:
                    raise ProvisionError("manual handoff changed during provisioning")
            if recovering:
                from .provision_cleanup_intent import _recovery_plan
                with self.session_factory.begin() as s:
                    if s.bind.dialect.name == "sqlite":
                        s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                    intent = s.get(ProvisionCleanupIntent, node_id)
                    if intent is None and cleanup_not_started:
                        pass
                    elif not intent or not intent.recovery_payload_enc or len(intent.recovery_payload_enc) > 220000:
                        raise ProvisionError("cleanup recovery context unavailable")
                    else:
                        _recovery_plan(s, self.crypto, intent, self.crypto.decrypt(intent.recovery_payload_enc))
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
            # Legacy reconciliation only inspects the host; a failed inspection
            # cannot leave a remote mutation running.
            if not legacy_recovery:
                preflight_no_effect = False
            if manual_handoff:
                executor = await open_pinned_management_executor(
                    node_obj, self.settings, self.crypto, options.get("approved_host_fingerprint"))
                await verify_manual_handoff(self.session_factory, node_id, executor, manual_snapshot)
            else:
                connection = (self.executor_factory(node_obj, self.settings, self.crypto, self.session_factory,
                                bootstrap_auth_policy=options.get("bootstrap_auth_policy", "mixed"))
                            if self.executor_factory is open_executor
                            else self.executor_factory(node_obj, self.settings))
                if asyncio.iscoroutine(connection) or isinstance(connection, asyncio.Future):
                    executor = await connection
                else:
                    executor = connection
            if recovering or retry:
                await executor.verify_management(node_obj, self.settings)

            def commit_handoff(username, private_key, public_key):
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
                        checkpoint = ProvisionHandoff(node_id=row.id, origin_job_id=job_id, bootstrap_user=executor.bootstrap_user,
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

            extra = dict(restored)
            if snapshot.get("ssh_private_key_enc"):
                extra["ssh_private_key"] = self.crypto.decrypt(snapshot["ssh_private_key_enc"])
            if snapshot.get("ssh_password_enc"):
                extra["ssh_password"] = self.crypto.decrypt(snapshot["ssh_password_enc"])
            ctx = StepContext(node_obj, self.settings, executor, options, token,
                              [token, extra.get("ssh_private_key", ""), extra.get("ssh_password", "")], extra,
                              commit_handoff=commit_handoff, crypto_encrypt=self.crypto.encrypt,
                              prepare_candidate=lambda name: self.prepare_candidate(snapshot["id"], name, executor, expected_node),
                              session_factory=self.session_factory)
            if options.get("harden") is True and not manual_handoff:
                from .provision_cleanup_transport import CleanupTransport
                ctx.cleanup_transport = CleanupTransport(self.session_factory, self.crypto,
                                                         self.settings, executor, job_id)
            def update_network_checkpoint(session, apply):
                if session.bind.dialect.name == "sqlite":
                    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
                node = session.scalar(select(Node).where(Node.id == node_id).with_for_update())
                if node is None or checkpoint_context(session, node, self.settings, context_options) != context_hash:
                    raise ProvisionError("provisioning inputs changed during network step")
                apply()
                session.flush()
                session.get(ProvisionJob, job_id).checkpoint_context = checkpoint_context(
                    session, session.get(Node, node_id), self.settings, context_options)

            def start_network_mutation(plan, manager):
                with self.session_factory.begin() as session:
                    if session.bind.dialect.name == "sqlite":
                        session.connection().exec_driver_sql("BEGIN IMMEDIATE")
                    node = session.scalar(select(Node).where(Node.id == node_id).with_for_update())
                    job = session.scalar(select(ProvisionJob).where(ProvisionJob.id == job_id).with_for_update())
                    if (node is None or job is None or job.state != "running"
                            or job.network_mutation_intent is not None
                            or checkpoint_context(session, node, self.settings, context_options) != context_hash):
                        raise ProvisionError("network mutation reservation or inputs changed")
                    job.network_mutation_intent = {"plan": plan, "manager": manager}

            ctx.start_network_mutation = start_network_mutation
            ctx.network_mutation_job_id = job_id
            ctx.legacy_mutation_job_id = job_id
            ctx.update_network_checkpoint = update_network_checkpoint
            from .provision_steps import harden, mgmt_user
            if recovering and options.get("harden") is not True:
                raise ProvisionError("pending cleanup requires explicit harden opt-in")
            if not recovering and not completed_handoff and not manual_handoff and any(step.fn is mgmt_user for step in self.steps):
                name = options.get("mgmt_user", "wgoctopus")
                if name == "root" or not name.replace("-", "").replace("_", "").isalnum() or len(name) > 32:
                    raise ProvisionError("invalid mgmt_user")
                private, public = ctx.prepare_candidate(name)
                ctx.extra["pending_candidate"] = (private, public)
                ctx.secrets.append(private)
            from .provision_steps import detect, image, pull_key
            output_keys = {detect: ("distro", "codename", "arch"),
                           pull_key: ("pull_public_key",),
                           image: ("image", "agent_image_id", "agent_version", "image_id")}
            for seq, step in enumerate(self.steps):
                ctx._lines.clear()
                if manual_handoff:
                    with self.session_factory() as s:
                        if legacy_recovery and (recovery_evidence(s, s.get(ProvisionJob, job_id),
                                [item.name for item in self.steps]) != legacy_evidence
                                or checkpoint_context(s, s.get(Node, node_id), self.settings, context_options) != context_hash):
                            raise ProvisionError("legacy recovery evidence or current inputs changed")
                        if _snapshot(s, node_id) != manual_snapshot:
                            raise ProvisionError("manual handoff changed during provisioning")
                if completed_handoff:
                    with self.session_factory.begin() as s:
                        if s.bind.dialect.name == "sqlite":
                            s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                        validate_completed_handoff(s, node_id, snapshot, self.crypto)
                with self.session_factory.begin() as s:
                    row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                    # Health is time-sensitive: a prior success cannot authorize cleanup.
                    if retry and row.state in ("ok", "skipped") and step.name != "health check":
                        continue
                    row.state, row.started_at, row.log = "running", now_utc(), ""
                try:
                    if step.name in ("addresses", "hop network"):
                        with self.session_factory() as s:
                            if checkpoint_context(s, s.get(Node, node_id), self.settings, context_options) != context_hash:
                                raise ProvisionError("provisioning inputs changed before network step")
                    skip = ((recovering and step.fn is mgmt_user) or
                            ((completed_handoff or manual_handoff) and step.fn in (mgmt_user, harden)))
                    if manual_handoff and step.fn is harden:
                        ctx.log("bootstrap key retirement deferred: ownership is unproven; key retained; reconcile access manually before retirement")
                    if legacy_recovery:
                        from .provision_legacy_recovery import reconcile
                        historical_state = next(
                            (item[2] for item in legacy_evidence[1:] if item[1] == step.name), None)
                        outcome = await reconcile(ctx, step.name, historical_state)
                    else:
                        def complete_network_step(session, seq=seq):
                            row = session.scalar(select(ProvisionStep).where(
                                ProvisionStep.job_id == job_id, ProvisionStep.seq == seq).with_for_update())
                            if row is None or row.state != "running" or row.name != "addresses":
                                raise ProvisionError("network step changed before completion")
                            row.state, row.log, row.finished_at = "ok", "\n".join(ctx._lines), now_utc()
                            row.outputs = None

                        ctx.complete_network_step = complete_network_step
                        outcome = "skipped" if skip else await step.fn(ctx)
                    state = "skipped" if outcome == "skipped" else "ok"
                except asyncio.CancelledError:
                    ctx.log("cancelled")
                    with self.session_factory.begin() as s:
                        row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                        if row.state != "ok":
                            row.state, row.log, row.finished_at = "failed", "\n".join(ctx._lines), now_utc()
                    raise
                except Exception as exc:  # noqa: BLE001
                    msg = redact(str(exc)[:500], ctx.secrets)
                    ctx.log(msg)
                    with self.session_factory.begin() as s:
                        row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id, ProvisionStep.seq == seq))
                        if row.state != "ok":
                            row.state, row.log, row.finished_at = "failed", "\n".join(ctx._lines), now_utc()
                        job = s.get(ProvisionJob, job_id)
                        job.state, job.error, job.finished_at = "failed", msg, now_utc()
                        job.preflight_no_effect = preflight_no_effect and job.preflight_no_effect is not False
                    self._event("provision.failed", subject, {"job_id": job_id})
                    return
                with self.session_factory.begin() as s:
                    row = s.scalar(select(ProvisionStep).where(
                        ProvisionStep.job_id == job_id, ProvisionStep.seq == seq).with_for_update())
                    if row is None or (legacy_recovery and row.state != "running"):
                        raise ProvisionError("provision step changed before completion")
                    journal = {}
                    if legacy_recovery and row.outputs is not None:
                        if not isinstance(row.outputs, dict):
                            raise ProvisionError("legacy mutation journal changed; reconcile manually")
                        keys = {"legacy_mutation_intent", "legacy_mutation_context", "legacy_mutation_result"}
                        journal = {key: value for key, value in row.outputs.items() if key in keys}
                        if journal:
                            job = s.get(ProvisionJob, job_id)
                            intent = journal.get("legacy_mutation_intent")
                            result = journal.get("legacy_mutation_result")
                            if (not isinstance(intent, str) or not intent
                                    or journal.get("legacy_mutation_context") != job.checkpoint_context
                                    or result != {
                                        "operation": intent, "status": "remote_success",
                                    }):
                                raise ProvisionError("legacy mutation journal changed; reconcile manually")
                    row.state, row.log, row.finished_at = state, "\n".join(ctx._lines), now_utc()
                    if step.name in ("addresses", "hop network"):
                        context_hash = s.get(ProvisionJob, job_id).checkpoint_context
                    # Only explicitly public, step-owned outputs belong in the durable journal.
                    outputs = {key: value for key in output_keys.get(step.fn, ())
                               if isinstance((value := ctx.extra.get(key)), str)
                               and not any(secret and secret in value for secret in ctx.secrets)}
                    row.outputs = {**outputs, **journal} or None
            with self.session_factory.begin() as s:
                if legacy_recovery and (recovery_evidence(s, s.get(ProvisionJob, job_id),
                        [item.name for item in self.steps]) != legacy_evidence
                        or checkpoint_context(s, s.get(Node, node_id), self.settings, context_options) != context_hash):
                    raise ProvisionError("legacy recovery evidence or current inputs changed")
                if manual_handoff and _snapshot(s, node_id) != manual_snapshot:
                    raise ProvisionError("manual handoff changed during provisioning")
                if completed_handoff:
                    if s.bind.dialect.name == "sqlite":
                        s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                    validate_completed_handoff(s, node_id, snapshot, self.crypto)
                job = s.get(ProvisionJob, job_id)
                if legacy_recovery:
                    raise ProvisionError(
                        "read-only legacy verification completed, but historical evidence cannot be "
                        "committed atomically against concurrent legacy writers; pending operator reconciliation"
                    )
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
                    job.preflight_no_effect = preflight_no_effect and job.preflight_no_effect is not False
            self._event("provision.failed", subject, {"job_id": job_id})
            raise
        except Exception as exc:  # noqa: BLE001
            msg = (redact(str(exc)[:500], [token]) if isinstance(exc, ProvisionError)
                   else f"provisioning failed ({type(exc).__name__})")
            with self.session_factory.begin() as s:
                job = s.get(ProvisionJob, job_id)
                if job:
                    job.state, job.error, job.finished_at = "failed", msg, now_utc()
                    job.preflight_no_effect = preflight_no_effect and job.preflight_no_effect is not False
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

    def cancel_fenced_queued(self, job_id, fence):
        """Cancel an unstarted fenced job without performing remote operations."""
        from .node_fence import NodeFence, verify_node_fence

        if not isinstance(fence, NodeFence):
            raise ProvisionError("provisioning node fence is invalid or no longer live")
        with self.session_factory.begin() as s:
            if s.bind.dialect.name == "sqlite":
                s.connection().exec_driver_sql("BEGIN IMMEDIATE")
                s.connection().info["node_fence_immediate"] = s.connection().get_transaction()
            if not verify_node_fence(s.connection(), fence):
                raise ProvisionError("provisioning node fence is invalid or no longer live")
            job = s.scalar(select(ProvisionJob).where(ProvisionJob.id == job_id).with_for_update())
            if (job is None or str(job.node_id) != fence.node_id
                    or job.fence_owner != fence.owner or job.fence_generation != fence.generation):
                raise ProvisionError("provisioning job fence does not match")
            if job.state != "queued":
                raise ProvisionError("only queued fenced jobs can be cancelled")
            job.state, job.error, job.finished_at = "cancelled", "cancelled", now_utc()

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
                job_id = self.create_job(node_id, {k: v for k, v in options.items() if k not in ("auto", "approved_host_fingerprint")})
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
                "run_kind": job.run_kind, "retry_of_job_id": job.retry_of_job_id,
                "error": job.error, "created_at": job.created_at, "started_at": job.started_at, "finished_at": job.finished_at,
                "steps": [{"name": r.name, "state": r.state, "log": r.log, "started_at": r.started_at, "finished_at": r.finished_at}
                    for r in s.scalars(select(ProvisionStep).where(ProvisionStep.job_id == job_id).order_by(ProvisionStep.seq))]}

    def list_jobs(self, node_id=None, limit=100):
        with self.session_factory() as s:
            query = select(ProvisionJob).order_by(ProvisionJob.id.desc()).limit(limit)
            if node_id is not None:
                query = query.where(ProvisionJob.node_id == node_id)
            return [{"id": j.id, "node_id": j.node_id, "state": j.state, "error": j.error,
                     "run_kind": j.run_kind, "retry_of_job_id": j.retry_of_job_id,
                     "created_at": j.created_at, "started_at": j.started_at, "finished_at": j.finished_at} for j in s.scalars(query)]

    def recover_interrupted(self):
        with self.session_factory.begin() as s:
            jobs = list(s.scalars(select(ProvisionJob).where(ProvisionJob.state == "running")))
            for job in jobs:
                if job.fence_owner is not None or job.fence_generation is not None:
                    continue
                job.state, job.error, job.finished_at = "failed", "interrupted by restart", now_utc()
