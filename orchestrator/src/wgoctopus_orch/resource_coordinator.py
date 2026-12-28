"""Transactional FIFO admission; transaction ownership belongs to the caller."""

import asyncio
from dataclasses import dataclass
from enum import Enum
from threading import get_ident
from typing import Awaitable, Callable, Protocol

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from .models import CoordinatorResource, CoordinatorTicket


@dataclass(frozen=True)
class Identity:
    resource_id: str
    ticket_id: str
    operation_id: str
    attempt_id: str


class Status(Enum):
    LIVE = "live"
    FINISHED = "finished"
    UNKNOWN = "unknown"


class StatusProvider(Protocol):
    async def status(self, owner: Identity) -> Status: ...


@dataclass(frozen=True)
class ClaimResult:
    acquired: bool
    blocker: Identity | None = None


def begin(session: Session) -> None:
    """Start before any other SQL, including manager writes, in this transaction."""
    if session.in_transaction():
        raise RuntimeError("coordinator transaction must start on a fresh session")
    dialect = session.get_bind().dialect.name
    if dialect == "sqlite":
        session.execute(text("BEGIN IMMEDIATE"))
    elif dialect == "postgresql":
        session.begin()
    else:
        raise ValueError(f"unsupported coordinator database: {dialect}")

    session.info["coordinator_transaction"] = session.get_transaction()


def _lock(session: Session, resource_id: str) -> CoordinatorResource:
    if (
        not session.in_transaction()
        or session.info.get("coordinator_transaction") is not session.get_transaction()
    ):
        raise RuntimeError("call begin() before coordinator operations")
    dialect = session.get_bind().dialect.name
    # SQLite's physical transaction must already be a write transaction.
    if dialect == "sqlite":
        raw = session.connection().connection.driver_connection
        if not raw.in_transaction:
            raise RuntimeError("SQLite requires begin() before any SQL")
        insert = sqlite_insert
    elif dialect == "postgresql":
        insert = pg_insert
    else:
        raise ValueError(f"unsupported coordinator database: {dialect}")
    session.execute(
        insert(CoordinatorResource)
        .values(resource_id=resource_id, next_sequence=1)
        .on_conflict_do_nothing(index_elements=["resource_id"])
    )
    return session.execute(
        select(CoordinatorResource)
        .where(CoordinatorResource.resource_id == resource_id)
        .with_for_update()
    ).scalar_one()


def _identity(row: CoordinatorTicket) -> Identity:
    return Identity(row.resource_id, row.ticket_id, row.operation_id, row.attempt_id)


def _ticket(session: Session, identity: Identity) -> CoordinatorTicket | None:
    row = session.get(CoordinatorTicket, identity.ticket_id)
    return row if row is not None and _identity(row) == identity else None


def enqueue(session: Session, identity: Identity) -> int:
    resource = _lock(session, identity.resource_id)
    existing = _ticket(session, identity)
    if existing is not None:
        return existing.sequence
    sequence = resource.next_sequence
    resource.next_sequence += 1
    session.add(CoordinatorTicket(**vars(identity), sequence=sequence, state="waiting"))
    session.flush()
    return sequence


def claim(session: Session, identity: Identity) -> ClaimResult:
    _lock(session, identity.resource_id)
    ticket = _ticket(session, identity)
    if ticket is None or ticket.state not in ("waiting", "active"):
        return ClaimResult(False)
    active = session.scalar(
        select(CoordinatorTicket).where(
            CoordinatorTicket.resource_id == identity.resource_id,
            CoordinatorTicket.state == "active",
        )
    )
    if active is not None:
        return ClaimResult(
            active.ticket_id == identity.ticket_id,
            None if active.ticket_id == identity.ticket_id else _identity(active),
        )
    head = session.scalar(
        select(CoordinatorTicket)
        .where(
            CoordinatorTicket.resource_id == identity.resource_id,
            CoordinatorTicket.state == "waiting",
        )
        .order_by(CoordinatorTicket.sequence)
        .limit(1)
    )
    if head is None or head.ticket_id != identity.ticket_id:
        return ClaimResult(False)
    ticket.state = "active"
    session.flush()
    return ClaimResult(True)


def cancel_waiting(session: Session, identity: Identity) -> bool:
    _lock(session, identity.resource_id)
    ticket = _ticket(session, identity)
    if ticket is None or ticket.state != "waiting":
        return False
    ticket.state = "cancelled"
    session.flush()
    return True


def release(session: Session, identity: Identity) -> bool:
    """Caller must have confirmed task completion and cleanup."""
    _lock(session, identity.resource_id)
    ticket = _ticket(session, identity)
    if ticket is None or ticket.state != "active":
        return False
    ticket.state = "released"
    session.flush()
    return True


async def reconcile_blocker(session_factory, provider: StatusProvider, blocker: Identity) -> bool:
    """Query outside SQL; release only the exact finished owner after re-locking."""
    if await provider.status(blocker) is not Status.FINISHED:
        return False
    def release_transaction():
        with session_factory() as session:
            begin(session)
            changed = release(session, blocker)
            session.commit()
            return changed

    # Keep the whole session in one worker and wait for cleanup on cancellation.
    task = asyncio.create_task(asyncio.to_thread(release_transaction))
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            if not cancelled:
                raise
            break
    if cancelled:
        if not task.cancelled():
            task.exception()
        raise asyncio.CancelledError
    return task.result()


async def wait_before_retry(interval: float = 0.1) -> None:
    """Wait outside the manager transaction before retrying."""
    await asyncio.sleep(interval)


class IndeterminateResource(RuntimeError):
    """A transaction outcome is unknown; admission is disabled in this process."""


class AlreadyActive(RuntimeError):
    """An active ticket cannot be treated as permission to launch again."""


class GuardedTransaction:
    """Worker-local operations bound to one session and identity."""

    def __init__(self, session: Session, identity: Identity):
        self._session = session
        self._identity = identity
        self._thread = get_ident()
        self._active = True

    def _validate(self):
        if not self._active or get_ident() != self._thread:
            raise RuntimeError("guarded transaction is no longer active in this thread")

    def claim(self) -> ClaimResult:
        self._validate()
        return _guarded_claim(self._session, self._identity)

    def release(self) -> bool:
        self._validate()
        return release(self._session, self._identity)


def _guarded_claim(session: Session, identity: Identity) -> ClaimResult:
    _lock(session, identity.resource_id)
    ticket = _ticket(session, identity)
    if ticket is not None and ticket.state == "active":
        raise AlreadyActive(identity.ticket_id)
    return claim(session, identity)


class ManagerGuard:
    """Per-loop, per-resource guard around a caller-owned transaction.

    Use through manager_guard(); do not instantiate directly. All coordinator
    manager paths for a resource must use this interface on one event loop.
    """

    def __init__(self, resource_id: str):
        self.resource_id = resource_id
        self._lock = asyncio.Lock()
        self._uncertain = True
        self._committed = False
        self._used = False
        self._owner = None

    async def reconcile(self, check: Callable[[str], Awaitable[bool]]) -> bool:
        """Reopen only after manager confirms task and cleanup safety."""
        async with self._lock:
            self._uncertain = True
            if await check(self.resource_id) is not True:
                return False
            self._uncertain = False
            return True

    async def __aenter__(self):
        await self._lock.acquire()
        if self._uncertain:
            self._lock.release()
            raise IndeterminateResource(self.resource_id)
        self._committed = False
        self._used = False
        self._owner = asyncio.current_task()
        return self

    async def __aexit__(self, exc_type, exc, tb):
        try:
            if self._used and (exc_type is not None or not self._committed):
                self._uncertain = True
        finally:
            self._owner = None
            self._lock.release()

    async def run_transaction(self, session_factory, resource_id: str, callback, *, _identity=None):
        """Run a short synchronous callback(session) and commit in one worker.

        The callback must only touch this resource and must not manage or retain
        the session. Cancellation waits for the worker and may follow a commit.
        """
        if resource_id != self.resource_id:
            raise ValueError("resource belongs to another guard")

        def transaction():
            with session_factory() as session:
                try:
                    begin(session)
                    result = callback(session)
                    session.commit()
                    return result
                except BaseException:
                    session.rollback()
                    raise

        async with self:
            if _identity is not None:
                self._check(_identity)
            self._used = True
            task = asyncio.create_task(asyncio.to_thread(transaction))
            cancelled = False
            while not task.done():
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    cancelled = True
                except BaseException:
                    if not cancelled:
                        raise
                    break
            if cancelled and not task.cancelled() and task.exception() is not None:
                raise asyncio.CancelledError
            result = task.result()
            self.committed()
        if cancelled:
            raise asyncio.CancelledError
        return result

    async def run_guarded_transaction(self, session_factory, identity: Identity, callback):
        """Run callback(session, operations) and commit under the guard.

        Operations are bound to identity. Do not retain or share the session or
        operations, manage the transaction, or write for another resource.
        Cancellation waits for the worker and may follow a commit.
        """
        if identity.resource_id != self.resource_id:
            raise ValueError("identity belongs to another resource")

        def guarded_callback(session):
            operations = GuardedTransaction(session, identity)
            try:
                return callback(session, operations)
            finally:
                operations._active = False

        return await self.run_transaction(
            session_factory, identity.resource_id, guarded_callback, _identity=identity
        )

    def _check(self, identity: Identity):
        if self._owner is None or self._owner is not asyncio.current_task() or self._committed:
            raise RuntimeError("guard must be held before commit")
        if identity.resource_id != self.resource_id:
            raise ValueError("identity belongs to another resource")
        self._used = True

    def claim(self, session: Session, identity: Identity) -> ClaimResult:
        self._check(identity)
        return _guarded_claim(session, identity)

    def release(self, session: Session, identity: Identity) -> bool:
        self._check(identity)
        return release(session, identity)

    def committed(self):
        """Call only after the external transaction commit returns successfully."""
        if self._owner is None or self._owner is not asyncio.current_task() or not self._used or self._committed:
            raise RuntimeError("no uncommitted guarded operation")
        self._committed = True


def _manager_guard_with_new(resource_id: str) -> tuple[ManagerGuard, bool]:
    """Return the resource guard for the running event loop."""
    loop = asyncio.get_running_loop()
    guards = getattr(loop, "_wgoctopus_manager_guards", None)
    if guards is None:
        guards = loop._wgoctopus_manager_guards = {}
    if resource_id not in guards:
        guards[resource_id] = ManagerGuard(resource_id)
        return guards[resource_id], True
    return guards[resource_id], False


def manager_guard(resource_id: str) -> ManagerGuard:
    return _manager_guard_with_new(resource_id)[0]
