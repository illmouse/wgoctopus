"""Database-backed per-node leases and monotonically increasing fencing tokens.

This primitive is intentionally not wired into legacy mutation paths yet. Callers
must carry the returned generation, start a transaction (SQLite via
``begin_node_fence_transaction``), verify it, and hold that transaction through
the protected database write. PostgreSQL verification row-locks the fence row.
The database cannot fence or cancel a remote action.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine


@dataclass(frozen=True)
class NodeFence:
    node_id: str
    owner: str
    generation: int
    expires_at: datetime


class FenceBusy(RuntimeError):
    """The node currently has a live fence owner."""


MAX_LEASE_SECONDS = 86400


def _utc_datetime(value: datetime | None) -> datetime:
    if value is None:
        raise RuntimeError("database returned a fence without an expiry")
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def begin_node_fence_transaction(connection: Connection) -> None:
    """Begin the required protected transaction and record SQLite's immediate mode."""
    if connection.in_transaction():
        raise RuntimeError("node fence transaction must be started on an idle connection")
    if connection.dialect.name == "sqlite":
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        connection.info["node_fence_immediate"] = connection.get_transaction()
    elif connection.dialect.name == "postgresql":
        connection.begin()
    else:
        raise RuntimeError(f"unsupported fencing database: {connection.dialect.name}")


def _insert_if_missing(connection: Connection, node_id: str) -> None:
    if connection.dialect.name == "sqlite":
        connection.execute(
            text("INSERT INTO node_operation_fence(node_id,generation,owner,expires_at) "
                 "VALUES (:node,0,NULL,NULL) ON CONFLICT(node_id) DO NOTHING"),
            {"node": node_id},
        )
    elif connection.dialect.name == "postgresql":
        connection.execute(
            text("INSERT INTO node_operation_fence(node_id,generation,owner,expires_at) "
                 "VALUES (:node,0,NULL,NULL) ON CONFLICT(node_id) DO NOTHING"),
            {"node": node_id},
        )
    else:
        raise RuntimeError(f"unsupported fencing database: {connection.dialect.name}")


def acquire_node_fence(engine: Engine, node_id: str, owner: str, lease_seconds: int = 60) -> NodeFence:
    """Atomically acquire an expired/free row; generation increases on each acquisition.

    The operation is fail-closed: schema/connection/commit errors propagate. `owner`
    should be a fresh UUID for each operation. SQLite uses BEGIN IMMEDIATE to avoid
    a read-then-write race; PostgreSQL row locking is provided by the conditional
    UPDATE and unique primary key.
    """
    if (not node_id or not owner or isinstance(lease_seconds, bool)
            or not isinstance(lease_seconds, int) or not 1 <= lease_seconds <= MAX_LEASE_SECONDS):
        raise ValueError(f"node_id, owner, and lease_seconds in [1, {MAX_LEASE_SECONDS}] are required")
    try:
        UUID(owner)
    except (ValueError, AttributeError) as exc:
        raise ValueError("owner must be a UUID") from exc

    with engine.connect() as connection:
        if connection.dialect.name == "sqlite":
            connection.exec_driver_sql("BEGIN IMMEDIATE")
        else:
            connection.begin()
        try:
            _insert_if_missing(connection, node_id)
            if connection.dialect.name == "sqlite":
                changed = connection.execute(text("""
                    UPDATE node_operation_fence
                    SET generation=generation+1, owner=:owner,
                        expires_at=datetime('now', :lease)
                    WHERE node_id=:node AND (owner IS NULL OR expires_at <= CURRENT_TIMESTAMP)
                """), {"owner": owner, "node": node_id, "lease": f"+{lease_seconds} seconds"})
            else:
                changed = connection.execute(text("""
                    UPDATE node_operation_fence
                    SET generation=generation+1, owner=:owner,
                        expires_at=clock_timestamp() + (:lease * INTERVAL '1 second')
                    WHERE node_id=:node AND (owner IS NULL OR expires_at <= clock_timestamp())
                """), {"owner": owner, "node": node_id, "lease": lease_seconds})
            if changed.rowcount != 1:
                connection.rollback()
                raise FenceBusy(f"node {node_id!r} already has a live fence owner")
            row = connection.execute(
                text("SELECT generation, expires_at FROM node_operation_fence WHERE node_id=:node"),
                {"node": node_id},
            ).one()
            connection.commit()
            return NodeFence(node_id, owner, int(row.generation), _utc_datetime(row.expires_at))
        except Exception:
            if connection.in_transaction():
                connection.rollback()
            raise


def verify_node_fence(connection: Connection, fence: NodeFence) -> bool:
    """Verify while holding the transaction through the protected DB write.

    PostgreSQL locks the fence row before checking owner, generation, and expiry.
    The lock prevents a new generation from being installed through the protected
    DB write, but that write may still occur after the lease expires. SQLite
    requires begin_node_fence_transaction() (BEGIN IMMEDIATE). DB fencing cannot
    cancel or fence a remote action.
    """
    if not connection.in_transaction():
        raise RuntimeError("fence verification requires an open transaction")
    if connection.dialect.name == "postgresql":
        connection.execute(text("""
            SELECT node_id FROM node_operation_fence WHERE node_id=:node FOR UPDATE
        """), {"node": fence.node_id}).first()
        query = """SELECT 1 FROM node_operation_fence
                   WHERE node_id=:node AND owner=:owner AND generation=:generation
                     AND expires_at IS NOT NULL AND expires_at > clock_timestamp()"""
    elif connection.dialect.name == "sqlite":
        if (connection.info.get("node_fence_immediate") is not connection.get_transaction()
                or not connection.connection.driver_connection.in_transaction):
            raise RuntimeError("SQLite fence verification requires BEGIN IMMEDIATE")
        query = """SELECT 1 FROM node_operation_fence
                   WHERE node_id=:node AND owner=:owner AND generation=:generation
                     AND expires_at IS NOT NULL AND expires_at > CURRENT_TIMESTAMP"""
    else:
        raise RuntimeError(f"unsupported fencing database: {connection.dialect.name}")
    row = connection.execute(text(query), {
        "node": fence.node_id, "owner": fence.owner, "generation": fence.generation,
    }).first()
    return row is not None


def renew_node_fence(engine: Engine, fence: NodeFence, lease_seconds: int = 60) -> NodeFence:
    """Renew only a still-live owner; this does not prove remote quiescence."""
    if (isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int)
            or not 1 <= lease_seconds <= MAX_LEASE_SECONDS):
        raise ValueError(f"lease_seconds must be in [1, {MAX_LEASE_SECONDS}]")
    with engine.connect() as connection:
        begin_node_fence_transaction(connection)
        try:
            if not verify_node_fence(connection, fence):
                raise FenceBusy(f"node {fence.node_id!r} fence is no longer live")
            if connection.dialect.name == "sqlite":
                expiry = "datetime('now', :lease)"
                now = "CURRENT_TIMESTAMP"
                lease = f"+{lease_seconds} seconds"
            else:
                expiry = "clock_timestamp() + (:lease * INTERVAL '1 second')"
                now = "clock_timestamp()"
                lease = lease_seconds
            row = connection.execute(text(f"""
                UPDATE node_operation_fence SET expires_at={expiry}
                WHERE node_id=:node AND owner=:owner AND generation=:generation
                  AND expires_at > {now}
                RETURNING expires_at
            """), {"lease": lease, "node": fence.node_id, "owner": fence.owner,
                    "generation": fence.generation}).first()
            if row is None:
                raise FenceBusy(f"node {fence.node_id!r} fence is no longer live")
            renewed = NodeFence(fence.node_id, fence.owner, fence.generation,
                                _utc_datetime(row.expires_at))
            connection.commit()
            return renewed
        except Exception:
            if connection.in_transaction():
                connection.rollback()
            raise
