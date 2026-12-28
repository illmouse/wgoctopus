import asyncio
import os
import sqlite3
import threading

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from wgoctopus_orch import ownership
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, Operation
from wgoctopus_orch.operation_lifecycle import open_manager
from wgoctopus_orch.operation_manager import OperationManager


@pytest.fixture
def sessions(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'lifecycle.db'}")
    Base.metadata.create_all(engine)
    yield make_session_factory(engine)
    engine.dispose()


def test_recovery_and_exclusive_start(sessions):
    async def scenario():
        old = OperationManager(sessions)
        await old.recover_resource('r')
        identity = await old.register('r')
        manager = await open_manager(sessions)
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == 'cancelled'
        with pytest.raises(ownership.OwnershipBusy):
            await open_manager(sessions)
        with pytest.raises(RuntimeError, match='only allowed'):
            await manager.recover_resource('r')
        await manager.shutdown()
        successor = await open_manager(sessions)
        await successor.shutdown()
    asyncio.run(scenario())


def test_shutdown_holds_lock_through_cleanup_and_cancellation(sessions):
    async def scenario():
        manager = await open_manager(sessions, ['r'])
        identity = await manager.register('r')
        started, cleaning, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def work(ctx):
            started.set()
            await ctx.wait_cancel()
            cleaning.set()
            await release.wait()

        await manager.start(identity, work)
        await started.wait()
        shutdown = asyncio.create_task(manager.shutdown())
        await cleaning.wait()
        shutdown.cancel()
        with pytest.raises(ownership.OwnershipBusy):
            await open_manager(sessions)
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await shutdown
        successor = await open_manager(sessions)
        await successor.shutdown()
    asyncio.run(scenario())


def test_cancelled_start_holds_ownership_until_recovery_finishes(sessions, monkeypatch):
    async def scenario():
        started, release, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def recovery(self, resource_ids=()):
            started.set()
            await release.wait()
            finished.set()

        with monkeypatch.context() as patch:
            patch.setattr(OperationManager, 'recover_pending', recovery)
            opening = asyncio.create_task(open_manager(sessions))
            await started.wait()
            opening.cancel()
            await asyncio.sleep(0)
            opening.cancel()
            await asyncio.sleep(0)
            assert not opening.done()
            assert not finished.is_set()
            with pytest.raises(ownership.OwnershipBusy):
                await open_manager(sessions)
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await opening
            assert finished.is_set()
        successor = await open_manager(sessions)
        await successor.shutdown()
    asyncio.run(scenario())


def test_shutdown_drains_cancel_worker_and_rejects_new_calls(sessions, monkeypatch):
    from wgoctopus_orch import resource_coordinator as fifo

    async def scenario():
        manager = await open_manager(sessions, ['r'])
        identity = await manager.register('r')
        await manager.cancel(identity)
        entered, release = threading.Event(), threading.Event()
        original = fifo.cancel_waiting

        def blocked_cancel(session, candidate):
            entered.set()
            if not release.wait(5):
                raise TimeoutError('cancel worker not released')
            return original(session, candidate)

        monkeypatch.setattr(fifo, 'cancel_waiting', blocked_cancel)
        cancel = asyncio.create_task(manager.cancel(identity))
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            cancel.cancel()
            await asyncio.sleep(0)
            cancel.cancel()
            shutdown = asyncio.create_task(manager.shutdown())
            await asyncio.sleep(0)
            shutdown.cancel()
            await asyncio.sleep(0)
            shutdown.cancel()
            with pytest.raises(RuntimeError, match='not accepting'):
                await manager.cancel(identity)
            with pytest.raises(ownership.OwnershipBusy):
                await open_manager(sessions)
            assert not cancel.done()
            assert not shutdown.done()
        finally:
            release.set()
        with pytest.raises(asyncio.CancelledError):
            await cancel
        with pytest.raises(asyncio.CancelledError):
            await shutdown
        successor = await open_manager(sessions)
        await successor.shutdown()

    asyncio.run(scenario())


def test_cancelled_wait_drains_read_thread(sessions, monkeypatch):
    async def scenario():
        manager = await open_manager(sessions, ['r'])
        identity = await manager.register('r')
        await manager.cancel(identity)
        entered, release = threading.Event(), threading.Event()
        original = manager.sessions

        def blocked_session():
            entered.set()
            if not release.wait(5):
                raise TimeoutError('read worker not released')
            return original()

        monkeypatch.setattr(manager, 'sessions', blocked_session)
        waiter = asyncio.create_task(manager.wait(identity))
        shutdown = None
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            waiter.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiter
            shutdown = asyncio.create_task(manager.shutdown())
            await asyncio.sleep(0)
            with pytest.raises(ownership.OwnershipBusy):
                await open_manager(sessions)
            assert not shutdown.done()
        finally:
            release.set()
        await shutdown
        successor = await open_manager(sessions)
        await successor.shutdown()

    asyncio.run(scenario())


def test_start_failure_releases_ownership(sessions, monkeypatch):
    async def fail(self, resource_ids=()):
        raise ValueError('recovery failed')

    async def scenario():
        with monkeypatch.context() as patch:
            patch.setattr(OperationManager, 'recover_pending', fail)
            with pytest.raises(ValueError, match='recovery failed'):
                await open_manager(sessions)
        manager = await open_manager(sessions)
        await manager.shutdown()
    asyncio.run(scenario())


def test_wrong_loop_rejected(sessions):
    async def scenario():
        manager = await open_manager(sessions)
        errors = []

        def other_loop():
            try:
                asyncio.run(manager.shutdown())
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=other_loop)
        thread.start()
        thread.join()
        assert len(errors) == 1 and 'another event loop' in str(errors[0])
        await manager.shutdown()
    asyncio.run(scenario())


@pytest.mark.skipif(not hasattr(os, 'fork'), reason='requires fork')
def test_fork_rejects_all_actions_and_preserves_parent_lock(sessions):
    async def scenario():
        manager = await open_manager(sessions, ['r'])
        identity = await manager.register('r')
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            try:
                actions = [
                    lambda: manager.recover_resource('r'),
                    lambda: manager.recover_pending(),
                    lambda: manager.register('r'),
                    lambda: manager.start(identity, None),
                    lambda: manager.cancel(identity),
                    lambda: manager.wait(identity),
                    lambda: manager.status(identity),
                    lambda: manager.cancellation_status(identity),
                    lambda: manager.shutdown(),
                ]
                for action in actions:
                    try:
                        result = action()
                        if asyncio.iscoroutine(result):
                            result.send(None)
                    except ownership.OwnershipError as exc:
                        assert 'another process' in str(exc)
                    else:
                        raise AssertionError('inherited action was accepted')
                os.write(write_fd, b'ok')
            except BaseException as exc:
                os.write(write_fd, repr(exc).encode())
            finally:
                os.close(write_fd)
                os._exit(0)
        os.close(write_fd)
        try:
            result = os.read(read_fd, 4096)
            _, status = os.waitpid(pid, 0)
            assert os.waitstatus_to_exitcode(status) == 0
            assert result == b'ok', result
            with pytest.raises(ownership.OwnershipBusy):
                await open_manager(sessions)
            assert await manager.status(identity) is not None
        finally:
            os.close(read_fd)
            await manager.shutdown()
        successor = await open_manager(sessions)
        await successor.shutdown()
    asyncio.run(scenario())


def test_released_ownership_rejects_actions(sessions):
    async def scenario():
        manager = await open_manager(sessions)
        manager._owner.release()
        with pytest.raises(ownership.OwnershipError, match='no longer held'):
            await manager.register('r')
        with pytest.raises(ownership.OwnershipError, match='no longer held'):
            await manager.shutdown()
    asyncio.run(scenario())


def test_creator_mismatch_rejected_during_recovery(tmp_path):
    expected = tmp_path / 'expected.db'
    actual = tmp_path / 'actual.db'
    expected.touch()
    actual.touch()
    engine = create_engine(f'sqlite:///{expected}', creator=lambda: sqlite3.connect(actual))
    try:
        with pytest.raises(ownership.OwnershipError, match='does not match'):
            asyncio.run(open_manager(sessionmaker(bind=engine)))
        owner = ownership.acquire(f'sqlite:///{expected}')
        owner.release()
    finally:
        engine.dispose()


def test_creator_checked_again_on_later_connection(tmp_path):
    expected = tmp_path / 'expected.db'
    actual = tmp_path / 'actual.db'
    setup = make_engine(f'sqlite:///{expected}')
    Base.metadata.create_all(setup)
    setup.dispose()
    actual.touch()
    targets = iter([expected, expected, actual])
    engine = create_engine(
        f'sqlite:///{expected}', poolclass=NullPool,
        creator=lambda: sqlite3.connect(next(targets), check_same_thread=False),
    )

    async def scenario():
        manager = await open_manager(sessionmaker(bind=engine), ['r'])
        with pytest.raises(ownership.OwnershipError, match='does not match'):
            await manager.register('r')
        with pytest.raises(RuntimeError, match='shutdown failed'):
            await manager.shutdown()

    try:
        asyncio.run(scenario())
        with sqlite3.connect(actual) as connection:
            assert connection.execute("SELECT count(*) FROM sqlite_master").fetchone()[0] == 0
    finally:
        engine.dispose()


def test_unsupported_backend_fails_closed():
    engine = create_engine('sqlite:///:memory:')
    with pytest.raises(ownership.OwnershipError):
        asyncio.run(open_manager(sessionmaker(bind=engine)))
    engine.dispose()


def test_queue_methods_enforce_ownership_process_and_loop(sessions, monkeypatch):
    async def scenario():
        manager = await open_manager(sessions)
        assert manager.queue_version('r') == 0

        async def check_errors(error, match):
            with pytest.raises(error, match=match):
                manager.queue_version('r')
            with pytest.raises(error, match=match):
                await manager.wait_queue_change('r', 0)

        with monkeypatch.context() as patch:
            patch.setattr(manager, '_pid', -1)
            await check_errors(ownership.OwnershipError, 'another process')
        with monkeypatch.context() as patch:
            patch.setattr(manager, '_loop', object())
            await check_errors(RuntimeError, 'another event loop')
        await manager.shutdown()
        await check_errors(ownership.OwnershipError, 'no longer held')

    asyncio.run(scenario())


def test_cleanup_barrier_admitted_before_shutdown(sessions):
    async def scenario():
        manager = await open_manager(sessions, ["barrier-manager"])
        identity = await manager.register("barrier-manager")
        started, cleaning, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def work(ctx):
            started.set()
            await ctx.wait_cancel()
            cleaning.set()
            await release.wait()

        await manager.start(identity, work)
        await started.wait()
        barrier = asyncio.create_task(manager.drain_on_error(identity))
        await cleaning.wait()
        closing = asyncio.create_task(manager.shutdown())
        await asyncio.sleep(0)
        barrier.cancel()
        await asyncio.sleep(0)
        assert not barrier.done() and not closing.done()
        with pytest.raises(ownership.OwnershipBusy):
            await open_manager(sessions)
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(barrier, 3)
        await asyncio.wait_for(closing, 3)
        await manager.drain_on_error(identity)
        successor = await open_manager(sessions)
        await successor.shutdown()

    asyncio.run(scenario())


def test_executor_shutdown_fails_without_releasing_ownership(sessions):
    async def scenario():
        manager = await open_manager(sessions, ['executor-shutdown-regression'])
        identity = await manager.register('executor-shutdown-regression')
        rejected, release = asyncio.Event(), asyncio.Event()

        async def work(ctx):
            with pytest.raises(RuntimeError, match='shutdown cannot be awaited from an executor'):
                await manager.shutdown()
            rejected.set()
            await ctx.wait_cancel()
            await release.wait()

        await manager.start(identity, work)
        await asyncio.wait_for(rejected.wait(), 3)
        assert not manager._closing
        with pytest.raises(ownership.OwnershipBusy):
            await open_manager(sessions)
        closing = asyncio.create_task(manager.shutdown())
        await asyncio.wait_for(manager._tasks[identity].context.wait_cancel(), 3)
        with pytest.raises(ownership.OwnershipBusy):
            await open_manager(sessions)
        release.set()
        await asyncio.wait_for(closing, 3)
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == 'succeeded'
        successor = await open_manager(sessions)
        await successor.shutdown()

    asyncio.run(scenario())


def test_finalizer_failure_retains_owner_after_cancelled_shutdown(sessions, monkeypatch):
    from wgoctopus_orch import resource_coordinator as fifo

    async def scenario():
        manager = await open_manager(sessions, ['finalizer-failure'])
        identity = await manager.register('finalizer-failure')
        started, finalizing, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        guard = fifo.manager_guard(identity.resource_id)
        original = guard.run_guarded_transaction

        async def fail_finalizer(sessions, candidate, callback):
            if callback.__name__ == 'finish':
                finalizing.set()
                await release.wait()
                raise RuntimeError('finalizer failed')
            return await original(sessions, candidate, callback)

        async def work(ctx):
            started.set()
            await ctx.wait_cancel()

        monkeypatch.setattr(guard, 'run_guarded_transaction', fail_finalizer)
        await manager.start(identity, work)
        await asyncio.wait_for(started.wait(), 3)
        closing = asyncio.create_task(manager.shutdown())
        try:
            await asyncio.wait_for(finalizing.wait(), 3)
            closing.cancel()
            await asyncio.sleep(0)
            assert not closing.done()
            with pytest.raises(ownership.OwnershipBusy):
                await open_manager(sessions)
            release.set()
            with pytest.raises((asyncio.CancelledError, RuntimeError)):
                await asyncio.wait_for(closing, 3)
            assert manager._owned_shutdown_task.done()
            with pytest.raises(RuntimeError, match='shutdown failed'):
                await manager.shutdown()
            with pytest.raises(ownership.OwnershipBusy):
                await open_manager(sessions)
        finally:
            release.set()
            if not closing.done():
                await asyncio.gather(closing, return_exceptions=True)
            # Test cleanup only: the injected finalizer is known to have stopped.
            manager._owner.release()

    asyncio.run(scenario())


def test_new_resource_after_startup_and_concurrent_registration(sessions):
    async def scenario():
        manager = await open_manager(sessions)
        identities = await asyncio.gather(*(manager.register('node:new') for _ in range(3)))
        assert len({identity.ticket_id for identity in identities}) == 3
        for identity in identities:
            await manager.cancel(identity)
        await manager.shutdown()
    asyncio.run(scenario())


def test_existing_uncertain_guard_is_not_reopened(sessions):
    from wgoctopus_orch import resource_coordinator as fifo

    async def scenario():
        manager = await open_manager(sessions)
        guard = fifo.manager_guard('node:uncertain')
        with pytest.raises(fifo.IndeterminateResource):
            await manager.register('node:uncertain')
        with pytest.raises(fifo.IndeterminateResource):
            async with guard:
                pass
        with pytest.raises(RuntimeError, match='shutdown failed'):
            await manager.shutdown()
        manager._owner.release()
    asyncio.run(scenario())


def test_new_guard_does_not_open_persisted_resource(sessions):
    from wgoctopus_orch import resource_coordinator as fifo
    from wgoctopus_orch.models import CoordinatorResource

    async def scenario():
        manager = await open_manager(sessions)
        with sessions() as session:
            session.add(CoordinatorResource(resource_id='node:persisted', next_sequence=1))
            session.commit()
        with pytest.raises(fifo.IndeterminateResource):
            await manager.register('node:persisted')
        with pytest.raises(RuntimeError, match='shutdown failed'):
            await manager.shutdown()
        manager._owner.release()
    asyncio.run(scenario())
