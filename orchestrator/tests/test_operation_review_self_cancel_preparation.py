import asyncio
import uuid

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch.resource_coordinator import manager_guard


@pytest.mark.parametrize('kind', ['error', 'result'])
@pytest.mark.parametrize('shutdown_while_blocked', [False, True])
def test_self_cancel_during_preparation_with_guard(tmp_path, kind, shutdown_while_blocked):
    engine = make_engine(f"sqlite:///{tmp_path / 'operations.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        execute_now, prepared = asyncio.Event(), asyncio.Event()

        class HostileError(Exception):
            def __str__(self):
                asyncio.current_task().cancel()
                prepared.set()
                return 'failure'

        class HostileList(list):
            def __iter__(self):
                asyncio.current_task().cancel()
                prepared.set()
                return super().__iter__()

        async def execute(_ctx):
            await execute_now.wait()
            if kind == 'error':
                raise HostileError()
            return HostileList([1, 2])

        assert (await manager.start(identity, execute)).acquired
        guard = manager_guard(resource)
        async with guard:
            execute_now.set()
            await asyncio.wait_for(prepared.wait(), 5)
            waiter = asyncio.create_task(manager.wait(identity))
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            assert not waiter.done()
            shutdown = asyncio.create_task(manager.shutdown()) if shutdown_while_blocked else None
            if shutdown is not None:
                await asyncio.sleep(0)
                assert not shutdown.done()
            with sessions() as session:
                assert session.get(Operation, identity.operation_id).state == 'running'
                assert session.get(CoordinatorTicket, identity.ticket_id).state == 'active'
        result = await asyncio.wait_for(waiter, 5)
        assert result.state == ('failed' if kind == 'error' else 'succeeded')
        assert result.error == ('failure' if kind == 'error' else None)
        assert result.result == (None if kind == 'error' else [1, 2])
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == result.state
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
        if shutdown is not None:
            await asyncio.wait_for(shutdown, 5)
            manager = OperationManager(sessions)
            await manager.recover_resource(resource)
        following = await manager.register(resource)
        assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(following)).state == 'succeeded'
        await asyncio.wait_for(manager.shutdown(), 5)

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
