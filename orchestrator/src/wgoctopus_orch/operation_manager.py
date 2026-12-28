"""Local task lifecycle management over durable operation and FIFO records.

One manager on one event loop must own each resource. Reconciliation and
process ownership must be established by the application before use.
"""

import asyncio
import json
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from . import resource_coordinator as fifo
from sqlalchemy import select

from .models import CoordinatorResource, CoordinatorTicket, Operation
from .operation_store import register_operation, transition_operation


@dataclass(frozen=True)
class CancellationStatus:
    requests: int
    acknowledged: bool
    durable: bool


class AttemptContext:
    def __init__(self, identity: fifo.Identity):
        self.identity = identity
        self._requests = 0
        self._acknowledged = False
        self._changed = asyncio.Event()

    @property
    def cancel_requested(self) -> bool:
        return self._requests > 0

    def _request(self) -> bool:
        if self._acknowledged:
            return False
        self._requests += 1
        self._changed.set()
        self._changed = asyncio.Event()
        return True

    async def wait_cancel(self, after: int = 0) -> int:
        while self._requests <= after:
            if self._acknowledged:
                raise RuntimeError('cancellation already acknowledged')
            await self._changed.wait()
        return self._requests

    def acknowledge_cancel(self) -> bool:
        if not self.cancel_requested or self._acknowledged:
            return False
        self._acknowledged = True
        self._changed.set()
        return True


@dataclass
class _Task:
    identity: fifo.Identity
    task: asyncio.Task | None = None
    started: bool = False
    executing: bool = False
    executor_task: asyncio.Task | None = None
    context: AttemptContext = field(init=False)
    cancel_durable: bool = False
    released: bool = False

    def __post_init__(self):
        self.context = AttemptContext(self.identity)


@dataclass(frozen=True)
class OperationResult:
    state: str
    result: object = None
    error: str | None = None


class TicketNotWaiting(RuntimeError):
    """A start cannot be retried: the ticket is terminal or missing."""

    def __init__(self, identity, state):
        self.identity = identity
        self.state = state
        super().__init__(f"ticket {identity.ticket_id} is {state or 'missing'}")


async def _await_cleanup(task):
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    if cancelled:
        if not task.cancelled():
            task.exception()
        raise asyncio.CancelledError
    return task.result()


async def _prepare_value(callback):
    # Serialization can cancel its current task even when it returns normally.
    outcome = asyncio.get_running_loop().create_future()

    async def prepare():
        try:
            outcome.set_result((True, callback()))
        except BaseException as exc:
            outcome.set_result((False, exc))

    task = asyncio.create_task(prepare())
    try:
        await asyncio.shield(task)
    except asyncio.CancelledError:
        if not outcome.done() or asyncio.current_task().cancelling():
            raise
    success, value = outcome.result()
    if not success:
        raise value
    return value


def _ordinary_group(exc):
    if not issubclass(type(exc), BaseExceptionGroup):
        return exc if issubclass(type(exc), Exception) else None

    # Postorder traversal preserves group structure and child order without derive.
    stack = [(exc, iter(BaseExceptionGroup.exceptions.__get__(exc)), [])]
    while stack:
        group, children, parts = stack[-1]
        child = next(children, None)
        if child is None:
            part = ExceptionGroup(BaseExceptionGroup.message.__get__(group), parts) if parts else None
            stack.pop()
            if not stack:
                return part
            if part is not None:
                stack[-1][2].append(part)
        elif issubclass(type(child), BaseExceptionGroup):
            stack.append((child, iter(BaseExceptionGroup.exceptions.__get__(child)), []))
        elif issubclass(type(child), Exception):
            parts.append(child)


def _has_external(exc):
    stack = [exc]
    while stack:
        current = stack.pop()
        if issubclass(type(current), BaseExceptionGroup):
            stack.extend(reversed(BaseExceptionGroup.exceptions.__get__(current)))
        elif not issubclass(type(current), (Exception, asyncio.CancelledError)):
            return True
    return False


class OperationManager:
    def __init__(self, session_factory):
        self.sessions = session_factory
        self._tasks = {}
        self._registered = set()
        self._registrations = set()
        self._recovery_reads = set()
        self._registration_error = None
        self._closing = False
        self._queue_versions = {}
        self._queue_events = {}
        self._queue_errors = {}
        self._queue_cancel_errors = {}

    def queue_version(self, resource_id):
        """Snapshot before start; versions are local to this manager and loop."""
        return self._queue_versions.get(resource_id, 0)

    def _queue_changed(self, resource_id):
        self._queue_versions[resource_id] = self._queue_versions.get(resource_id, 0) + 1
        event = self._queue_events.pop(resource_id, None)
        if event is not None:
            event.set()

    async def wait_queue_change(self, resource_id, version):
        """Wait for a newer version, or raise on shutdown/finalization failure.

        Snapshot before start, then wait with that snapshot when not acquired.
        start raises TicketNotWaiting for a terminal or missing ticket.
        A wakeup is a hint to retry, not a reservation. One manager and event
        loop must own the resource; out-of-process mutations are not observed.
        """
        while True:
            if self._closing:
                raise RuntimeError('operation manager is shutting down')
            if resource_id in self._queue_errors:
                raise RuntimeError('queue finalization failed') from self._queue_errors[resource_id]
            errors = self._queue_cancel_errors.get(resource_id)
            if errors:
                raise RuntimeError('queue finalization failed') from next(iter(errors.values()))
            current = self.queue_version(resource_id)
            if current != version:
                return current
            event = self._queue_events.setdefault(resource_id, asyncio.Event())
            await event.wait()

    async def recover_resource(self, resource_id):
        """Recover local tickets after the previous manager has stopped.

        Remote completion cannot be inferred and is the executor's responsibility.
        """
        if self._closing or self._registrations or any(
            i.resource_id == resource_id for i in self._registered | set(self._tasks)
        ):
            raise RuntimeError('recovery requires a fresh manager for this resource')
        guard = fifo.manager_guard(resource_id)

        def recover_transaction():
            with self.sessions() as session:
                fifo.begin(session)
                tickets = session.scalars(select(CoordinatorTicket).where(
                    CoordinatorTicket.resource_id == resource_id,
                    CoordinatorTicket.state.in_(['waiting', 'active']),
                )).all()
                for ticket in tickets:
                    identity = fifo.Identity(ticket.resource_id, ticket.ticket_id, ticket.operation_id, ticket.attempt_id)
                    operation = session.get(Operation, identity.operation_id)
                    if operation is None or operation.attempt_id != identity.attempt_id:
                        raise RuntimeError('ticket has no matching operation attempt')
                    if ticket.state == 'waiting':
                        if operation.state != 'queued' or not fifo.cancel_waiting(session, identity):
                            raise RuntimeError('inconsistent waiting ticket')
                        transition_operation(session, identity.operation_id, identity.attempt_id, 'queued', 'cancelled')
                    else:
                        if operation.state not in ('running', 'cancelling', 'interrupted'):
                            raise RuntimeError('inconsistent active ticket')
                        if operation.state != 'interrupted':
                            transition_operation(session, identity.operation_id, identity.attempt_id, operation.state, 'interrupted')
                        if not fifo.release(session, identity):
                            raise RuntimeError('active ticket disappeared')
                session.commit()
                return True

        async def recover(_):
            if self._closing or self._registrations or any(
                i.resource_id == resource_id for i in self._registered | set(self._tasks)
            ):
                raise RuntimeError('recovery requires a fresh manager for this resource')
            task = asyncio.create_task(asyncio.to_thread(recover_transaction))
            cancelled = False
            while not task.done():
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    cancelled = True
                except Exception:
                    break
            try:
                result = task.result()
            except BaseException as exc:
                self._queue_errors[resource_id] = exc
                self._queue_changed(resource_id)
                if cancelled:
                    raise asyncio.CancelledError from exc
                raise
            self._queue_errors.pop(resource_id, None)
            self._queue_cancel_errors.pop(resource_id, None)
            self._queue_changed(resource_id)
            if cancelled:
                raise asyncio.CancelledError
            return result

        return await guard.reconcile(recover)

    async def recover_pending(self, resource_ids=()):
        """Recover persisted resources and explicitly supplied resource IDs."""
        def resources():
            with self.sessions() as session:
                return list(session.scalars(select(CoordinatorResource.resource_id)))

        if self._closing:
            raise RuntimeError('operation manager is shutting down')
        task = asyncio.create_task(asyncio.to_thread(resources))
        self._recovery_reads.add(task)
        task.add_done_callback(self._recovery_reads.discard)
        ids = set(await _await_cleanup(task)) | set(resource_ids)
        return {resource_id: await self.recover_resource(resource_id) for resource_id in ids}

    def _check_shutdown_caller(self):
        if any(entry.executor_task is asyncio.current_task() for entry in self._tasks.values()):
            raise RuntimeError('shutdown cannot be awaited from an executor')

    async def shutdown(self):
        """Reject new work and await cleanup despite caller cancellation."""
        self._check_shutdown_caller()
        self._closing = True
        for event in self._queue_events.values():
            event.set()
        self._queue_events.clear()
        if not hasattr(self, '_shutdown_task'):
            self._shutdown_task = asyncio.create_task(self._shutdown())
        return await _await_cleanup(self._shutdown_task)

    async def _shutdown(self):
        await asyncio.gather(*(asyncio.shield(t) for t in self._recovery_reads), return_exceptions=True)
        registrations = await asyncio.gather(
            *(asyncio.shield(t) for t in self._registrations), return_exceptions=True
        )
        identities = self._registered | set(self._tasks)
        tasks = [entry.task for entry in self._tasks.values()]
        results = await asyncio.gather(*(self.cancel(i) for i in identities), return_exceptions=True)
        results += await asyncio.gather(*(asyncio.shield(t) for t in tasks), return_exceptions=True)
        errors = [result for result in registrations + results if isinstance(result, BaseException)]
        if errors or self._registration_error is not None:
            raise RuntimeError('operation shutdown failed') from (errors[0] if errors else self._registration_error)

    async def register(self, resource_id, operation_id=None):
        guard = fifo.manager_guard(resource_id)
        if self._closing:
            raise RuntimeError('operation manager is shutting down')

        def register_transaction(session):
            operation = register_operation(session, operation_id)
            identity = fifo.Identity(resource_id, str(uuid.uuid4()), operation.id, operation.attempt_id)
            fifo.enqueue(session, identity)
            return identity

        async def register_and_track():
            identity = await guard.run_transaction(self.sessions, resource_id, register_transaction)
            self._registered.add(identity)
            return identity

        task = asyncio.create_task(register_and_track())
        self._registrations.add(task)

        def registration_done(done):
            self._registrations.discard(done)
            if not done.cancelled() and done.exception() is not None:
                self._registration_error = done.exception()

        task.add_done_callback(registration_done)
        cancelled = False
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled = True
            except Exception:
                break
        if cancelled:
            if not task.cancelled() and task.exception() is None and not self._closing:
                await _await_cleanup(asyncio.create_task(self.cancel(task.result())))
            raise asyncio.CancelledError
        identity = task.result()
        if self._closing:
            raise RuntimeError('operation manager is shutting down')
        return identity

    async def start(
        self, identity: fifo.Identity, executor: Callable[[AttemptContext], Awaitable[object]]
    ) -> fifo.ClaimResult:
        """Run after a confirmed claim; raise TicketNotWaiting if not retryable.

        The exception state is the terminal ticket state, or None if missing.
        A non-acquired ClaimResult means the ticket is still waiting.
        """
        if self._closing:
            raise RuntimeError('operation manager is shutting down')
        existing = self._tasks.get(identity)
        if existing is not None:
            if not existing.released or not existing.task.done():
                raise fifo.AlreadyActive(identity.ticket_id)
            self._tasks.pop(identity)
        gate = asyncio.get_running_loop().create_future()
        entry = _Task(identity)
        run_coro = self._run_gated(entry, executor, gate)
        try:
            entry.task = asyncio.create_task(run_coro)
        except BaseException:
            run_coro.close()
            raise
        entry.task.add_done_callback(lambda task: self._task_done(identity, task))
        self._tasks[identity] = entry
        guard = fifo.manager_guard(identity.resource_id)

        def claim(session, ops):
            result = ops.claim()
            if result.acquired:
                transition_operation(session, identity.operation_id, identity.attempt_id, 'queued', 'running')
            else:
                ticket = fifo._ticket(session, identity)
                if ticket is None or ticket.state != 'waiting':
                    return result, TicketNotWaiting(identity, ticket.state if ticket else None)
            return result, None

        cancelled = False
        try:
            claim_coro = guard.run_guarded_transaction(self.sessions, identity, claim)
            try:
                claim_task = asyncio.create_task(claim_coro)
            except BaseException:
                claim_coro.close()
                raise
            while not claim_task.done():
                try:
                    await asyncio.shield(claim_task)
                except asyncio.CancelledError:
                    cancelled = True
                except Exception:
                    break
            result, terminal = claim_task.result()
        except BaseException:
            gate.set_result(False)
            self._tasks.pop(identity, None)
            raise
        if (cancelled or self._closing) and result.acquired:
            entry.context._request()
        gate.set_result(result.acquired)
        if not result.acquired:
            self._tasks.pop(identity, None)
        if cancelled:
            raise asyncio.CancelledError
        if terminal is not None:
            raise terminal
        return result

    def _task_done(self, identity, task):
        if not task.cancelled():
            task.exception()
        entry = self._tasks.get(identity)
        if entry is not None and entry.task is task and not task.cancelled() and task.exception() is None:
            self._registered.discard(identity)
        completed = [key for key, entry in self._tasks.items() if entry.task.done()]
        for key in completed[:-128]:
            self._tasks.pop(key, None)

    async def _run_gated(self, entry, executor, gate):
        if await gate:
            await self._run(entry, executor)

    async def _run(self, entry, executor):
        entry.started = True
        entry.executing = True
        state, result, error = 'succeeded', None, None
        external = None
        try:
            if entry.context.cancel_requested or self._closing:
                raise asyncio.CancelledError
            # Isolate executor cancellation from the ticket finalizer.
            signal = None

            async def execute():
                nonlocal signal
                # Keep asyncio's special handling of process signals until after cleanup.
                try:
                    if entry.context.cancel_requested or self._closing:
                        raise asyncio.CancelledError
                    return True, await executor(entry.context)
                except (SystemExit, KeyboardInterrupt) as exc:
                    signal = exc
                    return False, exc

            coro = execute()
            try:
                entry.executor_task = asyncio.create_task(coro)
            except BaseException:
                coro.close()
                raise
            try:
                succeeded, value = await entry.executor_task
            except asyncio.CancelledError:
                if signal is not None:
                    raise signal
                raise
            if not succeeded:
                raise value
            result = await _prepare_value(lambda: json.loads(json.dumps(value)))
        except BaseException as exc:
            try:
                external = exc if _has_external(exc) else None
                failure = _ordinary_group(exc)
            except BaseException as classification_error:
                external = (exc if not issubclass(type(exc), (Exception, asyncio.CancelledError))
                            else classification_error)
                failure = None
            if external is not None:
                state = 'interrupted'
            elif failure is None:
                state = 'cancelled'
            else:
                state = 'failed'
                try:
                    error = await _prepare_value(
                        lambda: str.encode(str(failure), 'utf-8', errors='backslashreplace').decode('utf-8')
                    )
                except (Exception, asyncio.CancelledError):
                    error = 'error message unavailable'
                except BaseException as exc:
                    state, external = 'interrupted', exc
        finally:
            entry.executing = False
        guard = fifo.manager_guard(entry.identity.resource_id)

        def finish(session, ops):
            operation = session.get(Operation, entry.identity.operation_id)
            source = operation.state if operation and operation.attempt_id == entry.identity.attempt_id else None
            transition_operation(session, entry.identity.operation_id, entry.identity.attempt_id, source, state, result=result, error=error)
            if not ops.release():
                raise RuntimeError('active ticket disappeared')

        try:
            await guard.run_guarded_transaction(self.sessions, entry.identity, finish)
        except BaseException as exc:
            self._queue_errors[entry.identity.resource_id] = exc
            self._queue_changed(entry.identity.resource_id)
            raise
        entry.released = True
        errors = self._queue_cancel_errors.get(entry.identity.resource_id)
        if errors is not None:
            errors.pop(entry.identity, None)
            if not errors:
                self._queue_cancel_errors.pop(entry.identity.resource_id, None)
        self._queue_changed(entry.identity.resource_id)
        if external is not None:
            raise external

    def cancellation_status(self, identity) -> CancellationStatus | None:
        entry = self._tasks.get(identity)
        if entry is None:
            return None
        ctx = entry.context
        return CancellationStatus(ctx._requests, ctx._acknowledged, entry.cancel_durable)

    async def drain_on_error(self, identity=None):
        if identity is not None:
            try:
                await self.cancel(identity)
            finally:
                await self.wait(identity)

    async def cancel(self, identity):
        entry = self._tasks.get(identity)
        live = entry is not None and not entry.task.done()
        notified = False
        if live:
            child = entry.executor_task
            if child is None or not child.done():
                notified = entry.context._request()
        requested = live and entry.context.cancel_requested
        active_only = requested and entry.started
        guard = fifo.manager_guard(identity.resource_id)

        def cancel_transaction(session):
            if not active_only and fifo.cancel_waiting(session, identity):
                transition_operation(session, identity.operation_id, identity.attempt_id, 'queued', 'cancelled')
                return True, True, False
            ticket = fifo._ticket(session, identity)
            if requested and ticket is not None and ticket.state == 'active':
                operation = session.get(Operation, identity.operation_id)
                if operation is None or operation.attempt_id != identity.attempt_id:
                    raise RuntimeError('active attempt mismatch')
                if operation.state == 'running':
                    transition_operation(session, identity.operation_id, identity.attempt_id, 'running', 'cancelling')
                    return True, False, True
                if operation.state != 'cancelling':
                    raise RuntimeError('invalid active operation state')
                return notified, False, True
            return notified, False, False

        def record_intent():
            # Neither possible commit outcome changes ownership. A fresh read
            # on retry or finalization accepts running and cancelling alike.
            with self.sessions() as session:
                fifo.begin(session)
                result = cancel_transaction(session)
                session.commit()
                return result

        async def cancel_and_track():
            if active_only:
                # Serialize with FIFO writes but do not mark a FIFO mutation.
                async with guard:
                    worker = asyncio.create_task(asyncio.to_thread(record_intent))
                    changed, waiting, durable = await _await_cleanup(worker)
            else:
                changed, waiting, durable = await guard.run_transaction(
                    self.sessions, identity.resource_id, cancel_transaction, _identity=identity
                )
            if waiting:
                self._registered.discard(identity)
                errors = self._queue_cancel_errors.get(identity.resource_id)
                if errors is not None:
                    errors.pop(identity, None)
                    if not errors:
                        self._queue_cancel_errors.pop(identity.resource_id, None)
                self._queue_changed(identity.resource_id)
            if durable:
                entry.cancel_durable = True
            return changed

        async def cancel_with_error_notification():
            try:
                return await cancel_and_track()
            except BaseException as exc:
                if active_only:
                    if not entry.released:
                        self._queue_cancel_errors.setdefault(identity.resource_id, {})[identity] = exc
                else:
                    self._queue_cancel_errors.setdefault(identity.resource_id, {})[identity] = exc
                self._queue_changed(identity.resource_id)
                raise

        return await _await_cleanup(asyncio.create_task(cancel_with_error_notification()))

    async def wait(self, identity):
        entry = self._tasks.get(identity)
        if entry is not None:
            await asyncio.shield(entry.task)

        def read():
            with self.sessions() as session:
                operation = session.get(Operation, identity.operation_id)
                ticket = session.get(CoordinatorTicket, identity.ticket_id)
                if (ticket is None or fifo._identity(ticket) != identity or operation is None
                        or operation.attempt_id != identity.attempt_id):
                    raise LookupError('no operation for this attempt')
                if operation.state not in ('succeeded', 'failed', 'cancelled', 'interrupted'):
                    raise LookupError('no local task for this attempt')
                return OperationResult(operation.state, operation.result, operation.error)

        return await asyncio.to_thread(read)

    async def status(self, identity):
        entry = self._tasks.get(identity)
        if entry is None:
            return fifo.Status.UNKNOWN
        if not entry.task.done():
            return fifo.Status.LIVE
        if entry.task.cancelled() or entry.task.exception() is not None:
            return fifo.Status.UNKNOWN
        return fifo.Status.FINISHED
