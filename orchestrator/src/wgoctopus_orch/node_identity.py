"""SSH host identity observation and explicit approval primitives."""

import asyncio
import ipaddress

import asyncssh
from sqlalchemy import exists, select, update
from sqlalchemy.exc import IntegrityError

from .models import Event, Node, NodeIdentity


class ProbeConnectionError(ValueError):
    """A classified probe connection failure."""


class IdentityConflict(ValueError):
    """The node or its observed identity changed during an operation."""


def canonical_host(host):
    try:
        address = ipaddress.ip_address(host)
        if address.is_unspecified or address.is_multicast or getattr(address, "scope_id", None):
            raise ValueError
        return str(address)
    except (TypeError, ValueError):
        raise ValueError("SSH host must be a unicast literal IP address") from None


def public_key(key):
    try:
        return " ".join(asyncssh.import_public_key(key).export_public_key().decode().split()[:2])
    except (TypeError, ValueError, asyncssh.Error):
        raise ValueError("invalid SSH host key") from None


def fingerprint(key):
    return asyncssh.import_public_key(key).get_fingerprint() if key else None


def identity_status(node, identity):
    try:
        host = canonical_host(node.ssh_host)
    except ValueError:
        host = None
    def details(prefix):
        key = getattr(identity, f"{prefix}_key", None)
        return {"host": getattr(identity, f"{prefix}_host", None),
                "port": getattr(identity, f"{prefix}_port", None),
                "fingerprint": fingerprint(key)}

    approved = details("trusted")
    candidate = details("observed")
    trusted = bool(host and identity and identity.trusted_key and
                   (identity.trusted_host, identity.trusted_port) == (host, node.ssh_port) and
                   (identity.observed_host, identity.observed_port, identity.observed_key) ==
                   (identity.trusted_host, identity.trusted_port, identity.trusted_key))
    return {"trusted": trusted, "state": "trusted" if trusted else "pending",
            "revision": identity.revision if identity else 0,
            "approved": approved, "candidate": candidate}


def _ensure_identity(session, node_id):
    if session.get(NodeIdentity, node_id) is None:
        connection = session.connection()
        if (connection.dialect.name == "sqlite" and
                not connection.connection.dbapi_connection.in_transaction):
            connection.exec_driver_sql("BEGIN")
        try:
            with session.begin_nested():
                session.add(NodeIdentity(node_id=node_id, revision=0))
                session.flush()
        except IntegrityError:
            pass


def _cas(session, node_id, raw_host, port, revision, *, observed_snapshot=None, **values):
    _ensure_identity(session, node_id)
    current_node = exists(select(Node.id).where(
        Node.id == node_id, Node.ssh_host == raw_host, Node.ssh_port == port))
    conditions = [NodeIdentity.node_id == node_id, NodeIdentity.revision == revision, current_node]
    if observed_snapshot is not None:
        observed_host, observed_port, observed_key = observed_snapshot
        conditions.extend([NodeIdentity.observed_host == observed_host,
                           NodeIdentity.observed_port == observed_port,
                           NodeIdentity.observed_key == observed_key])
    result = session.execute(update(NodeIdentity).where(
        *conditions,
    ).values(revision=NodeIdentity.revision + 1, **values)
        .execution_options(synchronize_session=False))
    if result.rowcount != 1:
        raise IdentityConflict("node identity changed during operation")
    session.expire_all()


def record_observation(session, node_id, raw_host, port, key, expected_revision):
    """Record a handshake against the exact raw address snapshot."""
    _cas(session, node_id, raw_host, port, expected_revision,
         observed_host=canonical_host(raw_host), observed_port=port, observed_key=public_key(key))


def invalidate_identity(session, node_id):
    """Clear the candidate and advance revision in the address-change transaction."""
    node = session.get(Node, node_id)
    if node is None:
        raise ValueError("unknown node")
    identity = session.get(NodeIdentity, node_id)
    revision = identity.revision if identity else 0
    _cas(session, node_id, node.ssh_host, node.ssh_port, revision,
         observed_host=None, observed_port=None, observed_key=None)


async def probe(session_factory, node_id, *, timeout=10):
    """Fetch an unauthenticated host key without holding a database session."""
    with session_factory() as session:
        node = session.get(Node, node_id)
        if node is None:
            raise ValueError("unknown node")
        raw_host, port = node.ssh_host, node.ssh_port
        identity = session.get(NodeIdentity, node_id)
        revision = identity.revision if identity else 0
    try:
        host = canonical_host(raw_host)
        key = await asyncio.wait_for(asyncssh.get_server_host_key(host, port, config=None), timeout)
        if key is None:
            raise ValueError("SSH server did not present a host key")
        key_text = public_key(key.export_public_key())
    except Exception as exc:
        with session_factory.begin() as session:
            _cas(session, node_id, raw_host, port, revision,
                 observed_host=None, observed_port=None, observed_key=None)
        if isinstance(exc, ConnectionRefusedError):
            raise ProbeConnectionError("connection_refused") from None
        if isinstance(exc, TimeoutError):
            raise ProbeConnectionError("connection_timeout") from None
        raise
    with session_factory.begin() as session:
        record_observation(session, node_id, raw_host, port, key_text, revision)
        return identity_status(session.get(Node, node_id), session.get(NodeIdentity, node_id))


def confirm(session, node_id, revision, candidate_fingerprint, actor):
    """Approve the stored candidate and audit within the caller's transaction."""
    node = session.get(Node, node_id)
    identity = session.get(NodeIdentity, node_id)
    if (node is None or identity is None or identity.revision != revision or
            not identity.observed_key):
        raise IdentityConflict("candidate identity changed before confirmation")
    try:
        host = canonical_host(node.ssh_host)
        key = public_key(identity.observed_key)
    except ValueError:
        raise IdentityConflict("invalid candidate identity") from None
    if ((identity.observed_host, identity.observed_port) != (host, node.ssh_port) or
            fingerprint(key) != candidate_fingerprint):
        raise IdentityConflict("candidate identity changed before confirmation")
    raw_host, port = node.ssh_host, node.ssh_port
    _cas(session, node_id, raw_host, port, revision,
         observed_snapshot=(identity.observed_host, identity.observed_port, identity.observed_key),
         trusted_host=host, trusted_port=port, trusted_key=key)
    session.add(Event(kind="node.identity.confirmed", subject=str(node_id),
                      data={"actor": actor, "host": host, "port": port,
                            "fingerprint": candidate_fingerprint}))
