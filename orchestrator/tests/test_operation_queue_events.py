import asyncio
import uuid

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket
from wgoctopus_orch.operation_manager import OperationManager


def test_queue_events_fifo_and_waiter_cancellation(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'events.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource, other = str(uuid.uuid4()), str(uuid.uuid4())
        await manager.recover_resource(resource)
        first = await manager.register(resource)
        second = await manager.register(resource)

        async def work(_ctx):
            return None

        version = manager.queue_version(resource)
        result = await manager.start(second, work)
        assert not result.acquired and result.blocker is None
        cancelled = asyncio.create_task(manager.wait_queue_change(resource, version))
        waiters = [asyncio.create_task(manager.wait_queue_change(resource, version)) for _ in range(3)]
        other_waiter = asyncio.create_task(manager.wait_queue_change(other, manager.queue_version(other)))
        await asyncio.sleep(0)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        assert await manager.cancel(first)
        assert all(v > version for v in await asyncio.wait_for(asyncio.gather(*waiters), 2))
        assert not other_waiter.done()
        other_waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await other_waiter
        with sessions() as session:
            assert session.get(CoordinatorTicket, first.ticket_id).state == 'cancelled'
        assert await asyncio.wait_for(manager.wait_queue_change(resource, version), 2) > version
        version = manager.queue_version(resource)
        assert (await manager.start(second, work)).acquired
        await manager.wait(second)
        assert await asyncio.wait_for(manager.wait_queue_change(resource, version), 2) > version
        with sessions() as session:
            assert session.get(CoordinatorTicket, second.ticket_id).state == 'released'
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_queue_wait_shutdown_and_finalization_error(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'failure.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        started, release = asyncio.Event(), asyncio.Event()

        async def work(_ctx):
            started.set()
            await release.wait()

        assert (await manager.start(identity, work)).acquired
        await started.wait()
        version = manager.queue_version(resource)
        waiter = asyncio.create_task(manager.wait_queue_change(resource, version))
        await asyncio.sleep(0)

        def unavailable():
            raise OSError('database unavailable')

        manager.sessions = unavailable
        release.set()
        with pytest.raises(OSError):
            await manager.wait(identity)
        with pytest.raises(RuntimeError, match='queue finalization failed') as exc:
            await asyncio.wait_for(waiter, 2)
        assert isinstance(exc.value.__cause__, OSError)
        with pytest.raises(RuntimeError, match='queue finalization failed'):
            await manager.wait_queue_change(resource, version)

        other = str(uuid.uuid4())
        shutdown_waiter = asyncio.create_task(manager.wait_queue_change(other, manager.queue_version(other)))
        await asyncio.sleep(0)
        with pytest.raises(RuntimeError, match='operation shutdown failed'):
            await manager.shutdown()
        with pytest.raises(RuntimeError, match='shutting down'):
            await asyncio.wait_for(shutdown_waiter, 2)
        with pytest.raises(RuntimeError, match='shutting down'):
            await manager.wait_queue_change(other, manager.queue_version(other))

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_cancelled_waiter_retry_is_terminal(tmp_path):
    from wgoctopus_orch.operation_manager import TicketNotWaiting

    engine = make_engine(f"sqlite:///{tmp_path / 'cancel-race.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        first = await manager.register(resource)
        waiting = await manager.register(resource)
        sleeping = asyncio.Event()
        executed = False

        async def work(_ctx):
            nonlocal executed
            executed = True

        async def retry():
            while True:
                version = manager.queue_version(resource)
                result = await manager.start(waiting, work)
                if result.acquired:
                    return
                sleeping.set()
                await manager.wait_queue_change(resource, version)

        waiter = asyncio.create_task(retry())
        await asyncio.wait_for(sleeping.wait(), 2)
        assert await manager.cancel(waiting)
        with pytest.raises(TicketNotWaiting) as exc:
            await asyncio.wait_for(waiter, 2)
        assert exc.value.identity == waiting
        assert exc.value.state == 'cancelled'
        assert (await manager.wait(waiting)).state == 'cancelled'
        assert not executed
        assert await manager.cancel(first)
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


@pytest.mark.parametrize('release_fails', [False, True])
def test_active_cancel_error_requires_confirmed_release(tmp_path, release_fails):
    engine = make_engine(f"sqlite:///{tmp_path / 'cancel-error.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        await manager.recover_resource('r')
        identity = await manager.register('r')
        started, release = asyncio.Event(), asyncio.Event()

        async def work(_ctx):
            started.set()
            await release.wait()

        assert (await manager.start(identity, work)).acquired
        await started.wait()
        version = manager.queue_version('r')
        manager.sessions = lambda: (_ for _ in ()).throw(OSError('offline'))
        with pytest.raises(OSError):
            await manager.cancel(identity)
        with pytest.raises(RuntimeError, match='queue finalization failed'):
            await manager.wait_queue_change('r', version)
        if not release_fails:
            manager.sessions = sessions
        release.set()
        if release_fails:
            with pytest.raises(OSError):
                await manager.wait(identity)
            with pytest.raises(RuntimeError, match='queue finalization failed'):
                await manager.wait_queue_change('r', version)
            manager.sessions = sessions
            with pytest.raises(RuntimeError, match='operation shutdown failed'):
                await manager.shutdown()
        else:
            await manager.wait(identity)
            assert await manager.wait_queue_change('r', version) > version
            await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_waiting_cancel_retry_clears_only_its_error(tmp_path, monkeypatch):
    from wgoctopus_orch import resource_coordinator as fifo

    engine = make_engine(f"sqlite:///{tmp_path / 'retry.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        await manager.recover_resource('r')
        first = await manager.register('r')
        second = await manager.register('r')
        guard = fifo.manager_guard('r')
        original = guard.run_transaction
        calls = 0

        async def fail_before_transaction(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls <= 2:
                raise OSError('before transaction')
            return await original(*args, **kwargs)

        monkeypatch.setattr(guard, 'run_transaction', fail_before_transaction)
        for identity in (first, second):
            with pytest.raises(OSError):
                await manager.cancel(identity)
        version = manager.queue_version('r')
        assert await manager.cancel(first)
        with pytest.raises(RuntimeError, match='queue finalization failed'):
            await manager.wait_queue_change('r', version)
        assert await manager.cancel(second)
        assert await manager.wait_queue_change('r', version) > version
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_uncertain_waiting_cancel_does_not_clear_quarantine(tmp_path):
    from wgoctopus_orch import resource_coordinator as fifo

    engine = make_engine(f"sqlite:///{tmp_path / 'uncertain.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        await manager.recover_resource('r')
        identity = await manager.register('r')
        manager.sessions = lambda: (_ for _ in ()).throw(OSError('offline'))
        with pytest.raises(OSError):
            await manager.cancel(identity)
        manager.sessions = sessions
        with pytest.raises(fifo.IndeterminateResource):
            await manager.cancel(identity)
        with pytest.raises(RuntimeError, match='queue finalization failed'):
            await manager.wait_queue_change('r', manager.queue_version('r'))

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_terminal_start_contract_before_and_after_eviction(tmp_path):
    from wgoctopus_orch.operation_manager import TicketNotWaiting

    engine = make_engine(f"sqlite:///{tmp_path / 'terminal.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        await manager.recover_resource('r')
        identity = await manager.register('r')
        calls = 0

        async def work(_ctx):
            nonlocal calls
            calls += 1

        assert (await manager.start(identity, work)).acquired
        await manager.wait(identity)
        assert identity in manager._tasks
        for _ in range(2):
            with pytest.raises(TicketNotWaiting) as exc:
                await manager.start(identity, work)
            assert exc.value.state == 'released'
        assert calls == 1
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
