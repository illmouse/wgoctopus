"""Opt-in single-loop manager ownership for trusted local SQLite databases.

This does not fence remote work or provide cross-host ownership. The database
file must already exist and satisfy the assumptions in ownership.py.
"""
import asyncio
import contextvars
import os
from pathlib import Path

from sqlalchemy import event

from . import ownership
from . import resource_coordinator as fifo
from .models import CoordinatorResource
from .operation_manager import OperationManager, _await_cleanup


_shutdown_cancel = contextvars.ContextVar('owned_manager_shutdown_cancel', default=None)


class OwnedOperationManager(OperationManager):
    """A manager created by open_manager; do not instantiate directly."""

    def __init__(self, sessions, owner):
        super().__init__(sessions)
        self._owner = owner
        self._pid = os.getpid()
        self._loop = asyncio.get_running_loop()
        self._ready = False
        self._external_calls = set()
        self._initializing = {}

    def _check(self, *, ready=True):
        if os.getpid() != self._pid:
            raise ownership.OwnershipError('operation manager belongs to another process')
        self._owner.__enter__()
        if asyncio.get_running_loop() is not self._loop:
            raise RuntimeError('operation manager belongs to another event loop')
        if ready and (not self._ready or self._closing):
            raise RuntimeError('operation manager is not accepting work')

    async def recover_resource(self, resource_id):
        self._check(ready=False)
        if self._ready or self._closing:
            raise RuntimeError('recovery is only allowed during startup')
        return await super().recover_resource(resource_id)

    async def recover_pending(self, resource_ids=()):
        self._check(ready=False)
        if self._ready or self._closing:
            raise RuntimeError('recovery is only allowed during startup')
        return await super().recover_pending(resource_ids)

    async def register(self, resource_id, operation_id=None):
        self._check()

        guard, created = fifo._manager_guard_with_new(resource_id)
        if created:
            async def never_used(_):
                def check():
                    with self.sessions() as session:
                        return session.get(CoordinatorResource, resource_id) is None

                return await _await_cleanup(asyncio.create_task(asyncio.to_thread(check)))

            # Existing uncertain guards can reflect an unknown commit.
            task = self._track_external(guard.reconcile(never_used))
            self._initializing[resource_id] = task
            task.add_done_callback(lambda done: self._initializing.pop(resource_id, None))
        task = self._initializing.get(resource_id)
        if task is not None:
            await _await_cleanup(task)
        self._check()
        return await super().register(resource_id, operation_id)

    async def start(self, identity, executor):
        self._check()
        return await super().start(identity, executor)

    def queue_version(self, resource_id):
        self._check()
        return super().queue_version(resource_id)

    async def wait_queue_change(self, resource_id, version):
        self._check()
        return await super().wait_queue_change(resource_id, version)

    def _track_external(self, coroutine):
        task = asyncio.create_task(coroutine)
        self._external_calls.add(task)

        def done(task):
            self._external_calls.discard(task)
            if not task.cancelled():
                task.exception()

        task.add_done_callback(done)
        return task

    async def drain_on_error(self, identity=None):
        """Join shutdown or drain cleanup; never call from executor or shutdown."""
        if os.getpid() != self._pid:
            raise ownership.OwnershipError("operation manager belongs to another process")
        if asyncio.get_running_loop() is not self._loop:
            raise RuntimeError("operation manager belongs to another event loop")
        if self._closing:
            return await _await_cleanup(self._owned_shutdown_task)
        self._check()

        async def cleanup():
            if identity is not None:
                try:
                    await super(OwnedOperationManager, self).cancel(identity)
                finally:
                    await super(OwnedOperationManager, self).wait(identity)

        return await _await_cleanup(self._track_external(cleanup()))

    async def cancel(self, identity):
        if _shutdown_cancel.get() is self:
            self._check(ready=False)
            return await super().cancel(identity)
        self._check()
        return await _await_cleanup(self._track_external(super().cancel(identity)))

    async def wait(self, identity):
        self._check()
        return await asyncio.shield(self._track_external(super().wait(identity)))

    async def _shutdown(self):
        token = _shutdown_cancel.set(self)
        try:
            return await super()._shutdown()
        finally:
            _shutdown_cancel.reset(token)

    async def status(self, identity):
        self._check()
        return await super().status(identity)

    def cancellation_status(self, identity):
        self._check()
        return super().cancellation_status(identity)

    async def shutdown(self):
        self._check(ready=False)
        self._check_shutdown_caller()
        if not hasattr(self, '_owned_shutdown_task'):
            self._closing = True

            async def close():
                try:
                    result = await super(OwnedOperationManager, self).shutdown()
                finally:
                    await asyncio.gather(*self._external_calls, return_exceptions=True)
                # Failed shutdown does not prove that every worker has stopped.
                self._owner.release()
                return result

            self._owned_shutdown_task = asyncio.create_task(close())
        return await _await_cleanup(self._owned_shutdown_task)


async def open_manager(session_factory, resource_ids=(), *, owner=None):
    """Acquire ownership, recover persisted resources, then admit work.

    The session factory must be bound to the same local SQLite engine for its
    entire lifetime. Unsupported URLs fail closed. Call shutdown on this loop.
    """
    options = getattr(session_factory, 'kw', {})
    engine = options.get('bind')
    if options.get('binds') or engine is None or not hasattr(engine, 'url'):
        raise ownership.OwnershipError('A directly bound SQLite engine is required')
    url = engine.url.render_as_string(hide_password=False)
    if owner is None:
        owner = ownership.acquire(url)
    else:
        path = ownership._database_path(url)
        if (not isinstance(owner, ownership.SQLiteOwnership) or owner._fd is None
                or owner.sidecar != path.with_name(path.name + '.ownership.lock')):
            raise ownership.OwnershipError('Ownership lease does not match the database')
    try:
        path = ownership._database_path(url)
        ownership.check_journal(path)

        def checked_session():
            session = session_factory()

            @event.listens_for(session, 'after_begin')
            def check_database(_session, _transaction, connection):
                if connection.engine is not engine:
                    raise ownership.OwnershipError('Session used a different engine')
                cursor = connection.connection.driver_connection.cursor()
                try:
                    cursor.execute('PRAGMA database_list')
                    databases = cursor.fetchall()
                finally:
                    cursor.close()
                try:
                    main = next(row[2] for row in databases if row[1] == 'main')
                    actual = Path(main).resolve(strict=True) if main else None
                except (StopIteration, OSError, RuntimeError, ValueError) as exc:
                    raise ownership.OwnershipError('Cannot verify SQLite connection database') from exc
                if actual != path:
                    raise ownership.OwnershipError('SQLite connection does not match owned database')

            return session

        manager = OwnedOperationManager(checked_session, owner)
        recovery = asyncio.create_task(manager.recover_pending(resource_ids))
        try:
            await asyncio.shield(recovery)
        except asyncio.CancelledError:
            # Keep ownership until recovery finishes, even on repeated cancellation.
            while not recovery.done():
                try:
                    await asyncio.shield(recovery)
                except asyncio.CancelledError:
                    pass
                except BaseException:
                    break
            if not recovery.cancelled():
                recovery.exception()
            raise
        manager._ready = True
        return manager
    except BaseException:
        owner.release()
        raise
