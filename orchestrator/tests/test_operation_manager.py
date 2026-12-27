import asyncio
import uuid

import pytest

from wgoctopus_orch import resource_coordinator as fifo
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, Operation
from wgoctopus_orch.operation_manager import OperationManager


def test_manager_lifecycle_and_cancellation(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'manager.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        resource = str(uuid.uuid4())
        guard = fifo.manager_guard(resource)

        async def safe(_):
            return True

        assert await guard.reconcile(safe)
        manager = OperationManager(sessions)
        first = await manager.register(resource)
        second = await manager.register(resource)
        started = asyncio.Event()
        cleanup = asyncio.Event()

        async def work(ctx):
            started.set()
            try:
                await ctx.wait_cancel()
                assert ctx.acknowledge_cancel()
                raise asyncio.CancelledError
            finally:
                cleanup.set()

        assert (await manager.start(first, work)).acquired
        await started.wait()
        assert not (await manager.start(second, work)).acquired
        assert await manager.cancel(first)
        await manager.wait(first)
        assert cleanup.is_set()
        assert await manager.status(first) is fifo.Status.FINISHED
        assert await manager.cancel(second)
        with sessions() as session:
            assert session.get(Operation, first.operation_id).state == 'cancelled'
            assert session.get(Operation, second.operation_id).state == 'cancelled'

    asyncio.run(scenario())
    engine.dispose()


def test_success_and_failure(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'results.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        resource = str(uuid.uuid4())
        async def safe(_):
            return True
        await fifo.manager_guard(resource).reconcile(safe)
        manager = OperationManager(sessions)
        async def success(_ctx):
            return {'value': 1}
        async def failure(_ctx):
            raise ValueError('bad')
        a = await manager.register(resource)
        assert (await manager.start(a, success)).acquired
        await manager.wait(a)
        b = await manager.register(resource)
        assert (await manager.start(b, failure)).acquired
        await manager.wait(b)
        with sessions() as session:
            assert session.get(Operation, a.operation_id).result == {'value': 1}
            assert session.get(Operation, b.operation_id).error == 'bad'

    asyncio.run(scenario())
    engine.dispose()

def test_start_prebinds_task_and_keeps_loop_responsive(tmp_path, monkeypatch):
    import threading

    engine = make_engine(f"sqlite:///{tmp_path / 'gate.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    entered, release = threading.Event(), threading.Event()
    original = fifo.GuardedTransaction.claim

    def blocked_claim(ops):
        entered.set()
        assert release.wait(5)
        return original(ops)

    monkeypatch.setattr(fifo.GuardedTransaction, 'claim', blocked_claim)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        assert await manager.recover_resource(resource)
        identity = await manager.register(resource)
        executed = asyncio.Event()

        async def work(_ctx):
            executed.set()

        start = asyncio.create_task(manager.start(identity, work))
        try:
            assert await asyncio.to_thread(entered.wait, 2)
            assert identity in manager._tasks
            assert not executed.is_set()
            with pytest.raises(fifo.AlreadyActive):
                await manager.start(identity, work)
        finally:
            release.set()
        assert (await start).acquired
        await manager.wait(identity)
        assert executed.is_set()

    asyncio.run(scenario())
    engine.dispose()
