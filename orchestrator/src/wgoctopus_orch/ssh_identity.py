"""Read-only primitives for using explicitly approved SSH host identities."""

from dataclasses import dataclass

import asyncssh

from . import node_identity
from .models import Node, NodeIdentity


@dataclass(frozen=True)
class ApprovedIdentitySnapshot:
    node_id: int
    raw_host: str
    canonical_host: str
    port: int
    public_key: str
    revision: int


ApprovedIdentity = ApprovedIdentitySnapshot


def load_approved_identity(session_factory, node):
    """Load an approved DB identity matching the caller's raw node address."""
    node_id = getattr(node, "id", None)
    if session_factory is None or node_id is None:
        raise ValueError("approved node identity and session factory are required")
    with session_factory() as session:
        current = session.get(Node, node_id)
        identity = session.get(NodeIdentity, node_id)
        if (current is None or
                (current.ssh_host, current.ssh_port) != (node.ssh_host, node.ssh_port) or
                not node_identity.identity_status(current, identity)["trusted"]):
            raise ValueError("approved current node identity is required")
        return ApprovedIdentitySnapshot(
            node_id=node_id, raw_host=current.ssh_host,
            canonical_host=node_identity.canonical_host(current.ssh_host),
            port=current.ssh_port, public_key=identity.trusted_key, revision=identity.revision)


def recheck_approved_identity(session_factory, node, snapshot):
    """Return whether the exact snapshot remains current and approved."""
    try:
        return load_approved_identity(session_factory, node) == snapshot
    except (ValueError, AttributeError, TypeError):
        return False


def strict_known_hosts(snapshot):
    """Pin AsyncSSH verification solely to the approved public key."""
    return ([asyncssh.import_public_key(snapshot.public_key)], [], [])
