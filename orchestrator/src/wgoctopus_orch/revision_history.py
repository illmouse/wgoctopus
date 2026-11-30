"""Encrypted desired-state history with redacted, structured summaries."""

import hashlib
import json

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .models import Event, Node, NodeRevision, NodeRevisionHistory, now_utc
from .renderer import render_node_state

REDACTED = "[REDACTED]"
SECRET_KEYS = (
    "private_key", "preshared_key", "header_protection_key",
    "password", "token", "secret",
)


def checksum_state(state):
    canonical = dict(state)
    canonical.pop("revision", None)
    return hashlib.sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _secret_key(key):
    return any(part in key.lower() for part in SECRET_KEYS)


def state_diff(before, after):
    changes = []
    missing = object()

    def walk(old, new, path, key=""):
        if _secret_key(key):
            if old is missing or new is missing or old != new:
                changes.append({"path": path, "before": REDACTED, "after": REDACTED})
            return
        if old is missing:
            old = {} if isinstance(new, dict) else [] if isinstance(new, list) else None
        if new is missing:
            new = {} if isinstance(old, dict) else [] if isinstance(old, list) else None
        if isinstance(old, dict) or isinstance(new, dict):
            old = old if isinstance(old, dict) else {}
            new = new if isinstance(new, dict) else {}
            for child in sorted(old.keys() | new.keys()):
                walk(old.get(child, missing), new.get(child, missing), f"{path}.{child}", child)
        elif isinstance(old, list) or isinstance(new, list):
            old = old if isinstance(old, list) else []
            new = new if isinstance(new, list) else []
            for index in range(max(len(old), len(new))):
                walk(
                    old[index] if index < len(old) else missing,
                    new[index] if index < len(new) else missing,
                    f"{path}[{index}]",
                )
        elif old != new:
            changes.append({"path": path, "before": old, "after": new})

    walk(before, after, "$")
    return changes


def mask_state(value, key=""):
    if _secret_key(key):
        return REDACTED
    if isinstance(value, dict):
        return {name: mask_state(item, name) for name, item in value.items()}
    if isinstance(value, list):
        return [mask_state(item) for item in value]
    return value


def load_state(entry, crypto):
    return json.loads(str(crypto.decrypt(entry.encrypted_state)))


def record_revision(
    session: Session, node_id, revision, checksum, state, crypto, *,
    actor="system", reason="publish", keep=50,
):
    previous = session.scalar(
        select(NodeRevisionHistory)
        .where(NodeRevisionHistory.node_id == node_id)
        .order_by(NodeRevisionHistory.revision.desc())
        .limit(1)
    )
    before = load_state(previous, crypto) if previous else {}
    entry = NodeRevisionHistory(
        node_id=node_id,
        revision=revision,
        checksum=checksum,
        created_at=now_utc(),
        actor=(actor or "system")[:128],
        reason=reason,
        encrypted_state=crypto.encrypt(
            json.dumps(state, sort_keys=True, separators=(",", ":"))
        ),
        summary=state_diff(before, state),
    )
    session.add(entry)
    session.flush()
    obsolete = select(NodeRevisionHistory.id).where(
        NodeRevisionHistory.node_id == node_id
    ).order_by(NodeRevisionHistory.revision.desc()).offset(keep)
    session.execute(delete(NodeRevisionHistory).where(
        NodeRevisionHistory.id.in_(obsolete)
    ))
    return entry


def current_state(session: Session, node_id, crypto):
    revision = session.get(NodeRevision, node_id)
    entry = session.scalar(select(NodeRevisionHistory).where(
        NodeRevisionHistory.node_id == node_id,
        NodeRevisionHistory.revision == revision.desired_revision,
    )) if revision else None
    return load_state(entry, crypto) if entry else render_node_state(session, node_id, crypto)


def ensure_revision_snapshot(session, node_id, crypto, *, keep=50):
    pointer = session.get(NodeRevision, node_id)
    if pointer is None:
        raise ValueError("unknown node")
    entry = session.scalar(select(NodeRevisionHistory).where(
        NodeRevisionHistory.node_id == node_id,
        NodeRevisionHistory.revision == pointer.desired_revision,
    ))
    if entry is None:
        state = render_node_state(session, node_id, crypto)
        checksum = pointer.desired_checksum or checksum_state(state)
        record_revision(
            session, node_id, pointer.desired_revision, checksum, state, crypto,
            reason="baseline", keep=keep,
        )
    return pointer


def restore_revision(session: Session, node_id, revision, crypto, *, actor="system", keep=50):
    node = session.get(Node, node_id)
    pointer = session.get(NodeRevision, node_id)
    entry = session.scalar(select(NodeRevisionHistory).where(
        NodeRevisionHistory.node_id == node_id,
        NodeRevisionHistory.revision == revision,
    ))
    if node is None or pointer is None or entry is None:
        raise ValueError("unknown revision")
    new_revision = pointer.desired_revision + 1
    state = load_state(entry, crypto)
    state["revision"] = new_revision
    checksum = checksum_state(state)
    pointer.desired_revision = new_revision
    pointer.desired_checksum = checksum
    pointer.updated_at = now_utc()
    node.pinned = True
    restored = record_revision(
        session, node_id, new_revision, checksum, state, crypto,
        actor=actor, reason="restore", keep=keep,
    )
    session.add(Event(
        kind="node.revision_restored",
        subject=str(node_id),
        data={"revision": new_revision, "restored_from": revision, "actor": actor},
    ))
    session.flush()
    return restored
