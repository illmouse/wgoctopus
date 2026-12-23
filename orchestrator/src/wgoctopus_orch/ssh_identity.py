"""Read-only primitives for using explicitly approved SSH host identities."""

from dataclasses import dataclass

import asyncssh

from . import node_identity
from .models import Node, NodeIdentity

IDENTITY_MESSAGES = {
    "identity_approval_required": "SSH host identity approval is required. Probe and approve the host key.",
    "identity_observation_required": "SSH host key observation is missing. Probe the host key.",
    "identity_mismatch": "The observed SSH host key differs from the approved key. Verify it before approval.",
    "identity_changed": "The SSH address or identity approval changed. Verify the current host key and retry.",
}


class IdentityFailure(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(IDENTITY_MESSAGES[code])


def identity_failure(node, identity):
    if identity is None or not identity.trusted_key:
        return IdentityFailure("identity_approval_required")
    try:
        host = node_identity.canonical_host(node.ssh_host)
    except ValueError:
        return IdentityFailure("identity_changed")
    if (identity.trusted_host, identity.trusted_port) != (host, node.ssh_port):
        return IdentityFailure("identity_changed")
    if not identity.observed_key:
        return IdentityFailure("identity_observation_required")
    if (identity.observed_host, identity.observed_port) != (host, node.ssh_port):
        return IdentityFailure("identity_changed")
    return IdentityFailure("identity_mismatch")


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
        raise IdentityFailure("identity_approval_required")
    with session_factory() as session:
        current = session.get(Node, node_id)
        identity = session.get(NodeIdentity, node_id)
        if current is None or (current.ssh_host, current.ssh_port) != (node.ssh_host, node.ssh_port):
            raise IdentityFailure("identity_changed")
        if not node_identity.identity_status(current, identity)["trusted"]:
            raise identity_failure(current, identity)
        return ApprovedIdentitySnapshot(
            node_id=node_id, raw_host=current.ssh_host,
            canonical_host=node_identity.canonical_host(current.ssh_host),
            port=current.ssh_port, public_key=identity.trusted_key, revision=identity.revision)


def load_approved_identity_in_session(session, node, expected=None):
    """Validate an approval in the caller's write transaction.

    The caller must serialize writers using BEGIN IMMEDIATE on SQLite.
    PostgreSQL locks Node then NodeIdentity until the caller ends the transaction.
    """
    node_id = getattr(node, 'id', None)
    if session is None or not session.in_transaction() or node_id is None:
        raise ValueError('active write transaction and node identity are required')
    raw_host, port = node.ssh_host, node.ssh_port
    current = session.get(Node, node_id, populate_existing=True, with_for_update=True)
    identity = session.get(NodeIdentity, node_id, populate_existing=True, with_for_update=True)
    if (current is None or
            (current.ssh_host, current.ssh_port) != (raw_host, port) or
            not node_identity.identity_status(current, identity)['trusted']):
        raise ValueError('approved current node identity is required')
    snapshot = ApprovedIdentitySnapshot(
        node_id=node_id, raw_host=current.ssh_host,
        canonical_host=node_identity.canonical_host(current.ssh_host),
        port=current.ssh_port, public_key=identity.trusted_key, revision=identity.revision)
    if expected is not None and snapshot != expected:
        raise ValueError('approved current node identity is required')
    return snapshot


def recheck_approved_identity(session_factory, node, snapshot):
    """Return whether the exact snapshot remains current and approved."""
    try:
        return load_approved_identity(session_factory, node) == snapshot
    except (ValueError, AttributeError, TypeError):
        return False


def strict_known_hosts(snapshot):
    """Pin AsyncSSH verification solely to the approved public key."""
    return ([asyncssh.import_public_key(snapshot.public_key)], [], [])


async def connect_approved(session_factory, node, snapshot, **connect_options):
    """Connect using an explicit current approval; caller owns the returned connection.

    Only the authentication and timeout options used by callers are accepted.
    A rejected host key is recorded using the snapshot's address and revision.
    """
    allowed = {'username', 'client_keys', 'password', 'connect_timeout',
               'client_certs', 'agent_path', 'pkcs11_provider', 'password_auth',
               'kbdint_auth', 'host_based_auth', 'gss_auth', 'public_key_auth',
               'preferred_auth', 'disable_trivial_auth', 'keepalive_interval',
               'keepalive_count_max'}
    conflicts = connect_options.keys() - allowed
    if conflicts:
        raise ValueError(f"protected SSH options: {', '.join(sorted(conflicts))}")
    if not isinstance(snapshot, ApprovedIdentitySnapshot) or not recheck_approved_identity(
            session_factory, node, snapshot):
        raise ValueError('approved current node identity is required')

    presented_keys = []

    class RejectUnknownHostKey(asyncssh.SSHClient):
        def validate_host_public_key(self, host, addr, port, key):
            presented_keys.append(key.export_public_key())
            return False

    try:
        connection = await asyncssh.connect(
            host=snapshot.canonical_host, port=snapshot.port,
            known_hosts=strict_known_hosts(snapshot), config=None,
            x509_trusted_certs=None, x509_trusted_cert_paths=[], gss_kex=False,
            client_factory=RejectUnknownHostKey, **connect_options)
    except Exception:
        if presented_keys:
            try:
                with session_factory.begin() as session:
                    node_identity.record_observation(
                        session, snapshot.node_id, snapshot.raw_host, snapshot.port,
                        presented_keys[-1], snapshot.revision)
            except node_identity.IdentityConflict:
                pass
        raise

    try:
        if not recheck_approved_identity(session_factory, node, snapshot):
            raise ValueError('approved node identity changed during connection')
        return connection
    except BaseException:
        connection.abort()
        raise
