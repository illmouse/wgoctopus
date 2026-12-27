import asyncio
import inspect
import uuid

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch import resource_coordinator as fifo


@pytest.mark.parametrize('case', ['shutdown', 'self_cancel', 'bytes'])
def test_terminal_state_and_next_admission(tmp_path, case):
    engine = make_engine(f"sqlite:///{tmp_path / 'lifecycle.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        called = False

        async def work(_ctx):
            nonlocal called
            called = True
            if case == 'self_cancel':
                asyncio.current_task().cancel()
            if case == 'bytes':
                return b'invalid'
            return 'ok'

        assert (await manager.start(identity, work)).acquired
        if case == 'shutdown':
            await manager.shutdown()
        outcome = await manager.wait(identity)
        expected = 'failed' if case == 'bytes' else 'cancelled'
        assert outcome.state == expected
        assert called == (case != 'shutdown')
        assert await manager.status(identity) is fifo.Status.FINISHED
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == expected
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
        if case == 'shutdown':
            manager = OperationManager(sessions)
            await manager.recover_resource(resource)
        following = await manager.register(resource)
        async def next_work(_ctx):
            return 'next'
        assert (await manager.start(following, next_work)).acquired
        assert (await manager.wait(following)).result == 'next'
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_first_task_creation_failure_closes_coroutine(tmp_path, monkeypatch):
    engine = make_engine(f"sqlite:///{tmp_path / 'create.db'}")
    Base.metadata.create_all(engine)

    async def scenario():
        manager = OperationManager(make_session_factory(engine))
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        seen = []
        original = asyncio.create_task

        def fail(coro):
            seen.append(coro)
            raise RuntimeError('task creation failed')

        async def work(_ctx):
            return None

        monkeypatch.setattr(asyncio, 'create_task', fail)
        with pytest.raises(RuntimeError, match='task creation failed'):
            await manager.start(identity, work)
        assert inspect.getcoroutinestate(seen[0]) == inspect.CORO_CLOSED
        monkeypatch.setattr(asyncio, 'create_task', original)
        assert (await manager.start(identity, work)).acquired
        assert (await manager.wait(identity)).state == 'succeeded'
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
