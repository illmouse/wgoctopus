import asyncio
import uuid

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch import resource_coordinator as fifo


@pytest.mark.parametrize('case', ['self_cancel_raise', 'late_cancel', 'bad_str'])
def test_executor_finalization_boundary(tmp_path, case):
    engine = make_engine(f"sqlite:///{tmp_path / 'boundary.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    class BadError(Exception):
        def __str__(self):
            raise RuntimeError('broken string')

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        next_identity = await manager.register(resource)
        cancellation = []

        async def work(_ctx):
            if case == 'self_cancel_raise':
                asyncio.current_task().cancel()
                raise RuntimeError('executor failed')
            if case == 'bad_str':
                raise BadError()
            # Runs after the executor completes but before its waiter resumes.
            asyncio.get_running_loop().call_soon(
                lambda: cancellation.append(asyncio.create_task(manager.cancel(identity)))
            )
            return 'ok'

        assert (await manager.start(identity, work)).acquired
        outcome = await asyncio.wait_for(manager.wait(identity), 5)
        if cancellation:
            await asyncio.wait_for(cancellation[0], 5)
        expected = 'succeeded' if case == 'late_cancel' else 'failed'
        assert outcome.state == expected
        if case == 'late_cancel':
            assert outcome.result == 'ok'
        elif case == 'self_cancel_raise':
            assert outcome.error == 'executor failed'
        else:
            assert outcome.error == 'error message unavailable'
        assert await manager.status(identity) is fifo.Status.FINISHED
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == expected
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'

        async def next_work(_ctx):
            return 'next'

        assert (await manager.start(next_identity, next_work)).acquired
        assert (await asyncio.wait_for(manager.wait(next_identity), 5)).result == 'next'
        await asyncio.wait_for(manager.shutdown(), 5)

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
