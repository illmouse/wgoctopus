"""Two-phase rotation of the per-node management SSH key.

A node is never left with only the new key: the new public key is appended to
``authorized_keys`` next to the old one, a fresh connection proves the new key works, and
only then is the database swapped. The old line is removed *after* that commit, which is the
point of no return: every intermediate state keeps at least one key the database knows about.

The database is touched twice: once to load a snapshot before the SSH work and once in a
short transaction for the swap itself. No network I/O happens inside an open transaction.
"""

import asyncio
import logging
import shlex
from datetime import timedelta
from types import SimpleNamespace

import asyncssh
from sqlalchemy import or_, select

from . import ssh_identity
from .models import Node, NodeIdentity, now_utc
from .provision import ProvisionError, open_executor
from .provision_steps import restricted_authorized_keys, sh
from .service import _event

log = logging.getLogger("wgoctopus.key_rotation")

SNAPSHOT_FIELDS = ("id", "name", "ssh_host", "ssh_port", "ssh_user", "ssh_password_enc",
                   "ssh_private_key_enc", "ssh_public_key", "ssh_key_id", "agent_port")

KEY_TYPES = ("ssh-", "ecdsa-", "sk-")


class KeyRotationError(Exception):
    """Rotation could not complete; ``code`` is a stable machine-readable reason."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def generate_management_keypair() -> tuple[str, str]:
    """A fresh ed25519 key as ``(private text, public line)``; never log the private part."""
    key = asyncssh.generate_private_key("ssh-ed25519", comment="wgoctopus:node-rotation")
    return key.export_private_key().decode(), key.export_public_key().decode().strip()


def key_part(public_line: str) -> str:
    """The base64 field of a public key line, skipping any authorized_keys options prefix."""
    fields = public_line.split() if isinstance(public_line, str) else []
    for index, field in enumerate(fields):
        if field.startswith(KEY_TYPES):
            if index + 1 >= len(fields):
                raise KeyRotationError("invalid_key")
            return fields[index + 1]
    raise KeyRotationError("invalid_key")


def _append_command(user: str) -> str:
    quoted = shlex.quote(user)
    return sh(
        f"user={quoted}; home=$(getent passwd \"$user\" | cut -d: -f6); "
        "[ -n \"$home\" ] || exit 1; "
        "install -d -m 0700 -o \"$user\" -g \"$user\" \"$home/.ssh\"; "
        "[ -f \"$home/.ssh/authorized_keys\" ] && [ -s \"$home/.ssh/authorized_keys\" ] && "
        "[ \"$(tail -c1 \"$home/.ssh/authorized_keys\")\" != \"\" ] && "
        "printf '\\n' >> \"$home/.ssh/authorized_keys\" || true; "
        "tee -a \"$home/.ssh/authorized_keys\" >/dev/null; "
        "chown \"$user:$user\" \"$home/.ssh/authorized_keys\"; "
        "chmod 0600 \"$home/.ssh/authorized_keys\""
    )


def _remove_command(user: str, keypart: str) -> str:
    quoted_user = shlex.quote(user)
    quoted_key = shlex.quote(keypart)
    return sh(
        f"user={quoted_user}; key={quoted_key}; "
        "home=$(getent passwd \"$user\" | cut -d: -f6); "
        "[ -n \"$home\" ] && [ -f \"$home/.ssh/authorized_keys\" ] || exit 0; "
        "tmp=$(mktemp); "
        "awk -v key=\"$key\" '{for (i=1;i<=NF;i++) if ($i==key) next; print}' "
        "\"$home/.ssh/authorized_keys\" > \"$tmp\"; "
        "cat \"$tmp\" > \"$home/.ssh/authorized_keys\"; rm -f \"$tmp\""
    )


async def _verify_new_key(snapshot, settings, private_text: str, session_factory, approval) -> None:
    """Prove the new key can log in, or raise ``verify_failed``."""
    try:
        key = asyncssh.import_private_key(private_text)
        conn = await ssh_identity.connect_approved(
            session_factory, snapshot, approval, username=snapshot.ssh_user,
            client_keys=[key], connect_timeout=settings.ssh_connect_timeout)
    except (OSError, TimeoutError, asyncssh.Error, ValueError) as exc:
        raise KeyRotationError("verify_failed") from exc
    command = "id -u" if snapshot.ssh_user == "root" else "sudo -n true"
    try:
        result = await asyncio.wait_for(conn.run(command, check=False),
                                        timeout=settings.ssh_connect_timeout)
        if result.exit_status:
            raise KeyRotationError("verify_failed")
    except (OSError, TimeoutError, asyncssh.Error) as exc:
        raise KeyRotationError("verify_failed") from exc
    finally:
        conn.close()
        await conn.wait_closed()


async def _snapshot(session_factory, node_id: int) -> SimpleNamespace:
    with session_factory() as session:
        node = session.get(Node, node_id)
        if node is None:
            raise KeyRotationError("not_found")
        if not node.ssh_private_key_enc:
            raise KeyRotationError("no_per_node_key")
        return SimpleNamespace(**{field: getattr(node, field) for field in SNAPSHOT_FIELDS})


async def rotate_node_ssh_key(node_id: int, settings, crypto, session_factory, *,
                              actor: str = "auto") -> dict:
    """Rotate one node's management key. Returns the public result; raises ``KeyRotationError``."""
    snapshot = await _snapshot(session_factory, node_id)
    try:
        approval = ssh_identity.load_approved_identity(session_factory, snapshot)
    except ValueError as exc:
        raise KeyRotationError("verify_failed") from exc
    try:  # the key actually used to connect is the only reliable source of the old public part
        old_key = asyncssh.import_private_key(crypto.decrypt(snapshot.ssh_private_key_enc))
        old_part = key_part(old_key.export_public_key().decode())
    except KeyRotationError:
        raise
    except Exception as exc:  # never echo key material
        raise KeyRotationError("invalid_key") from exc
    private_text, public_line = generate_management_keypair()
    fingerprint = asyncssh.import_public_key(public_line).get_fingerprint()
    executor = None
    try:
        try:
            executor = await open_executor(snapshot, settings, crypto, session_factory)
            line = restricted_authorized_keys(public_line, snapshot.agent_port)
            await executor.run(_append_command(snapshot.ssh_user), stdin=line.encode())
        except (ProvisionError, OSError, TimeoutError, asyncssh.Error) as exc:
            raise KeyRotationError("unreachable") from exc
        try:
            await _verify_new_key(snapshot, settings, private_text, session_factory, approval)
        except KeyRotationError:
            try:  # the old key still works; drop the unproven new line and leave the database alone
                await executor.run(_remove_command(snapshot.ssh_user, key_part(public_line)))
            except (ProvisionError, OSError, TimeoutError, asyncssh.Error):
                log.warning("could not remove the unverified key from node %s", node_id)
            raise
        # Commit the swap before removing the old line: this is the point of no return.
        rotated_at = now_utc()
        with session_factory.begin() as session:
            if session.get_bind().dialect.name == "sqlite":
                session.connection().exec_driver_sql("BEGIN IMMEDIATE")
            node = session.scalar(select(Node).where(Node.id == node_id).with_for_update())
            identity = session.scalar(
                select(NodeIdentity).where(NodeIdentity.node_id == node_id).with_for_update())
            context_fields = ("ssh_host", "ssh_port", "ssh_user", "ssh_password_enc",
                              "ssh_private_key_enc", "ssh_public_key", "ssh_key_id",
                              "agent_port")
            if (node is None or identity is None or
                    any(getattr(node, field) != getattr(snapshot, field)
                        for field in context_fields) or
                    identity.revision != approval.revision or
                    (identity.trusted_host, identity.trusted_port, identity.trusted_key) !=
                    (approval.canonical_host, approval.port, approval.public_key) or
                    (identity.observed_host, identity.observed_port, identity.observed_key) !=
                    (approval.canonical_host, approval.port, approval.public_key) or
                    (node.ssh_host, node.ssh_port) != (approval.raw_host, approval.port)):
                raise KeyRotationError("context_changed")
            node.ssh_private_key_enc = crypto.encrypt(private_text)
            node.ssh_public_key = public_line
            node.ssh_key_rotated_at = rotated_at
            _event(session, "node.ssh_key_rotated", node.name,
                   {"node_id": node.id, "by": actor, "fingerprint": fingerprint})
            name = node.name
        old_key_removed = True
        try:
            await executor.run(_remove_command(snapshot.ssh_user, old_part))
        except (ProvisionError, OSError, TimeoutError, asyncssh.Error) as exc:
            # Both keys still work and the database holds the new one; retry on the next cycle.
            old_key_removed = False
            log.warning("could not remove the old key from node %s (%s)", node_id,
                        type(exc).__name__)
    finally:
        if executor is not None:
            await executor.close()
    return {"node_id": node_id, "name": name, "status": "rotated",
            "fingerprint": fingerprint, "rotated_at": rotated_at,
            "old_key_removed": old_key_removed}


def nodes_due_for_rotation(session, settings) -> list[int]:
    """Ids of nodes with a per-node key that were never rotated or are past the interval."""
    cutoff = now_utc() - timedelta(seconds=float(settings.key_rotation_interval))
    return list(session.scalars(
        select(Node.id).where(
            Node.ssh_private_key_enc.is_not(None),
            or_(Node.ssh_key_rotated_at.is_(None), Node.ssh_key_rotated_at <= cutoff),
        ).order_by(Node.id)))


async def rotate_all_nodes(settings, crypto, session_factory, *, actor: str = "auto",
                           node_ids=None) -> list[dict]:
    """Rotate every node with a per-node key (or just ``node_ids``); one failure never aborts the rest."""
    with session_factory() as session:
        query = select(Node.id, Node.name).where(Node.ssh_private_key_enc.is_not(None))
        if node_ids is not None:
            ids = list(node_ids)
            if not ids:
                return []
            query = query.where(Node.id.in_(ids))
        rows = session.execute(query.order_by(Node.id)).all()
    results = []
    for node_id, name in rows:
        try:
            results.append(await rotate_node_ssh_key(node_id, settings, crypto, session_factory,
                                                     actor=actor))
        except KeyRotationError as exc:
            log.warning("key rotation failed for node %s (%s)", node_id, exc.code)
            results.append({"node_id": node_id, "name": name, "status": "failed",
                            "error": exc.code})
        except Exception as exc:  # noqa: BLE001 - one bad node must not stop the others
            log.error("key rotation crashed for node %s (%s)", node_id, type(exc).__name__)
            results.append({"node_id": node_id, "name": name, "status": "failed",
                            "error": "error"})
    return results


async def rotation_loop(stop, settings, crypto, session_factory):
    """Rotate due per-node keys on the live ``key_rotation_interval`` (seconds; 0 disables)."""
    while not stop.is_set():
        interval = float(settings.key_rotation_interval)
        if interval > 0:
            try:
                with session_factory() as session:
                    due = nodes_due_for_rotation(session, settings)
                if due:
                    results = await rotate_all_nodes(settings, crypto, session_factory,
                                                     actor="auto", node_ids=due)
                    failed = sum(result["status"] != "rotated" for result in results)
                    log.info("key rotation: %d rotated, %d failed", len(results) - failed, failed)
            except Exception as exc:  # noqa: BLE001 - the loop must never die
                log.error("key rotation failed (%s)", type(exc).__name__)
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval if interval > 0 else None)
        except TimeoutError:
            pass
