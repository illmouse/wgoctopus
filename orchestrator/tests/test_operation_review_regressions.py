import asyncio
import threading
import uuid

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base
from wgoctopus_orch.operation_manager import OperationManager


@pytest.mark.parametrize('cancel_recovery', [False, True])
def test_recovery_read_drains_before_shutdown(tmp_path, cancel_recovery):
    engine = make_engine(f"sqlite:///{tmp_path / 'recovery-read.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    entered, release, finished = threading.Event(), threading.Event(), threading.Event()

    def blocked_session():
        entered.set()
        try:
            if not release.wait(5):
                raise TimeoutError('read worker not released')
            return sessions()
        finally:
            finished.set()

    async def scenario():
        manager = OperationManager(blocked_session)
        recovery = asyncio.create_task(manager.recover_pending())
        shutdown = None
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            if cancel_recovery:
                recovery.cancel()
                await asyncio.sleep(0)
                recovery.cancel()
            shutdown = asyncio.create_task(manager.shutdown())
            await asyncio.sleep(0)
            shutdown.cancel()
            await asyncio.sleep(0)
            shutdown.cancel()
            assert not recovery.done()
            assert not shutdown.done()
            assert not finished.is_set()
            with pytest.raises(RuntimeError, match='shutting down'):
                await manager.recover_pending()
        finally:
            release.set()
        if cancel_recovery:
            with pytest.raises(asyncio.CancelledError):
                await recovery
        else:
            assert await recovery == {}
        with pytest.raises(asyncio.CancelledError):
            await shutdown
        assert finished.is_set()
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        release.set()
        engine.dispose()


def test_cancelled_shutdown_waits_for_executor_cleanup(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'shutdown.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        started, cleaning, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def work(ctx):
            started.set()
            try:
                await ctx.wait_cancel()
                assert ctx.acknowledge_cancel()
                raise asyncio.CancelledError
            finally:
                cleaning.set()
                await release.wait()

        await manager.start(identity, work)
        await started.wait()
        shutdown = asyncio.create_task(manager.shutdown())
        await cleaning.wait()
        shutdown.cancel()
        await asyncio.sleep(0)
        assert not shutdown.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await shutdown
        assert (await manager.wait(identity)).state == 'cancelled'

    asyncio.run(scenario())
    engine.dispose()


def test_recovery_enumeration_and_wait_results(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'recovery.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        old = OperationManager(sessions)
        first, second = str(uuid.uuid4()), str(uuid.uuid4())
        await old.recover_resource(first)
        await old.recover_resource(second)
        a = await old.register(first)
        b = await old.register(second)
        manager = OperationManager(sessions)
        assert await manager.recover_pending() == {first: True, second: True}
        assert (await manager.wait(a)).state == 'cancelled'
        assert (await manager.wait(b)).state == 'cancelled'
        c = await manager.register(first)
        third = str(uuid.uuid4())
        assert await manager.recover_resource(third)

        async def failure(_ctx):
            raise ValueError('bad')

        assert (await manager.start(c, failure)).acquired
        outcome = await manager.wait(c)
        assert (outcome.state, outcome.error) == ('failed', 'bad')

    asyncio.run(scenario())
    engine.dispose()


def test_cancel_start_during_claim_preserves_task_and_releases_ticket(tmp_path, monkeypatch):
    from wgoctopus_orch import resource_coordinator as fifo

    engine = make_engine(f"sqlite:///{tmp_path / 'cancel-start.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        guard = fifo.manager_guard(resource)
        original = guard.run_guarded_transaction
        claimed, proceed = asyncio.Event(), asyncio.Event()

        async def delayed(*args):
            result = await original(*args)
            claimed.set()
            await proceed.wait()
            return result

        monkeypatch.setattr(guard, 'run_guarded_transaction', delayed)
        ran = False

        async def work(_ctx):
            nonlocal ran
            ran = True

        start = asyncio.create_task(manager.start(identity, work))
        await claimed.wait()
        start.cancel()
        await asyncio.sleep(0)
        assert not start.done()
        proceed.set()
        with pytest.raises(asyncio.CancelledError):
            await start
        monkeypatch.setattr(guard, 'run_guarded_transaction', original)
        assert (await manager.wait(identity)).state == 'cancelled'
        assert not ran
        next_identity = await manager.register(resource)
        assert (await manager.start(next_identity, work)).acquired
        assert (await manager.wait(next_identity)).state == 'succeeded'

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_shutdown_during_claim_never_launches(tmp_path, monkeypatch):
    from wgoctopus_orch import resource_coordinator as fifo

    engine = make_engine(f"sqlite:///{tmp_path / 'race.db'}")
    Base.metadata.create_all(engine)

    async def scenario():
        manager = OperationManager(make_session_factory(engine))
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        guard = fifo.manager_guard(resource)
        original = guard.run_guarded_transaction
        claimed, proceed = asyncio.Event(), asyncio.Event()

        async def delayed(*args):
            result = await original(*args)
            claimed.set()
            await proceed.wait()
            return result

        monkeypatch.setattr(guard, 'run_guarded_transaction', delayed)
        ran = False

        async def work(_ctx):
            nonlocal ran
            ran = True

        start = asyncio.create_task(manager.start(identity, work))
        await claimed.wait()
        shutdown = asyncio.create_task(manager.shutdown())
        await asyncio.sleep(0)
        assert manager._closing
        proceed.set()
        await start
        monkeypatch.setattr(guard, 'run_guarded_transaction', original)
        await asyncio.wait_for(shutdown, 2)
        assert not ran
        assert (await manager.wait(identity)).state == 'cancelled'

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_recover_pending_opens_new_and_completed_resources(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'empty.db'}")
    Base.metadata.create_all(engine)

    async def scenario():
        sessions = make_session_factory(engine)
        old = OperationManager(sessions)
        completed, new = str(uuid.uuid4()), str(uuid.uuid4())
        await old.recover_resource(completed)
        identity = await old.register(completed)
        await old.cancel(identity)
        manager = OperationManager(sessions)
        assert await manager.recover_pending([new]) == {completed: True, new: True}
        await manager.register(completed)
        await manager.register(new)
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
