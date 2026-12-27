import asyncio
import uuid

import pytest
from sqlalchemy.orm import Session

from wgoctopus_orch import resource_coordinator as fifo
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import CancellationStatus, OperationManager


@pytest.fixture
def sessions(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'cooperative.db'}")
    Base.metadata.create_all(engine)
    try:
        yield make_session_factory(engine)
    finally:
        engine.dispose()


@pytest.mark.parametrize('shutdown', [False, True])
def test_retry_after_suppressed_self_cancel_and_cleanup(sessions, shutdown):
    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        owner = await manager.register(resource)
        follower = await manager.register(resource)
        ready, first, cleanup, release = (asyncio.Event() for _ in range(4))

        async def work(ctx):
            assert ctx.identity == owner and not ctx.acknowledge_cancel()
            asyncio.current_task().cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.sleep(0)
            ready.set()
            generation = await ctx.wait_cancel()
            assert generation == 1 and ctx.cancel_requested
            first.set()
            assert await ctx.wait_cancel(after=generation) == 2
            assert ctx.acknowledge_cancel() and not ctx.acknowledge_cancel()
            cleanup.set()
            await release.wait()
            raise asyncio.CancelledError

        assert (await manager.start(owner, work)).acquired
        await ready.wait()
        assert await manager.cancel(owner)
        await first.wait()
        assert manager.cancellation_status(owner) == CancellationStatus(1, False, True)
        assert manager.cancellation_status(follower) is None
        if shutdown:
            stopping = asyncio.create_task(manager.shutdown())
        else:
            assert await manager.cancel(owner)
        await cleanup.wait()
        assert not await manager.cancel(owner)
        assert manager.cancellation_status(owner) == CancellationStatus(2, True, True)
        assert await manager.status(owner) is fifo.Status.LIVE
        with sessions() as session:
            assert session.get(CoordinatorTicket, owner.ticket_id).state == 'active'
        if shutdown:
            assert not stopping.done()
        else:
            assert not (await manager.start(follower, lambda ctx: asyncio.sleep(0))).acquired
        release.set()
        assert (await manager.wait(owner)).state == 'cancelled'
        if shutdown:
            await stopping
        else:
            assert (await manager.start(follower, lambda ctx: asyncio.sleep(0))).acquired
            assert (await manager.wait(follower)).state == 'succeeded'
            await manager.shutdown()

    asyncio.run(asyncio.wait_for(scenario(), 5))


@pytest.mark.parametrize('committed', [False, True])
def test_ack_does_not_prevent_durable_repair(sessions, committed, monkeypatch):
    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        owner = await manager.register(resource)
        ready, ack, release = (asyncio.Event() for _ in range(3))

        async def work(ctx):
            ready.set()
            await ctx.wait_cancel()
            assert ctx.acknowledge_cancel()
            ack.set()
            await release.wait()
            return 'completed'

        assert (await manager.start(owner, work)).acquired
        await ready.wait()
        original = Session.commit

        def fail(session):
            if committed:
                original(session)
            raise OSError('lost commit response')

        with monkeypatch.context() as patch:
            patch.setattr(Session, 'commit', fail)
            with pytest.raises(OSError, match='lost commit response'):
                await manager.cancel(owner)
        await ack.wait()
        assert manager.cancellation_status(owner) == CancellationStatus(1, True, False)
        with sessions() as session:
            assert session.get(Operation, owner.operation_id).state == ('cancelling' if committed else 'running')
        assert await manager.cancel(owner) is not committed
        assert manager.cancellation_status(owner) == CancellationStatus(1, True, True)
        with sessions() as session:
            assert session.get(Operation, owner.operation_id).state == 'cancelling'
            assert session.get(CoordinatorTicket, owner.ticket_id).state == 'active'
        release.set()
        assert (await manager.wait(owner)).result == 'completed'
        await manager.shutdown()

    asyncio.run(asyncio.wait_for(scenario(), 5))


def test_unacknowledged_requests_do_not_force_outcome(sessions):
    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        owner = await manager.register(resource)
        ready, resume = asyncio.Event(), asyncio.Event()

        async def work(ctx):
            ready.set()
            await resume.wait()
            assert await ctx.wait_cancel() == 2
            return 'finished'

        assert (await manager.start(owner, work)).acquired
        await ready.wait()
        assert await manager.cancel(owner)
        assert await manager.cancel(owner)
        assert manager.cancellation_status(owner) == CancellationStatus(2, False, True)
        assert await manager.status(owner) is fifo.Status.LIVE
        resume.set()
        assert (await manager.wait(owner)).result == 'finished'
        await manager.shutdown()

    asyncio.run(asyncio.wait_for(scenario(), 5))


def test_cancel_between_claim_and_executor_entry(sessions):
    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        owner = await manager.register(resource)
        entered = asyncio.Event()

        async def work(ctx):
            entered.set()

        assert (await manager.start(owner, work)).acquired
        assert await manager.cancel(owner)
        assert (await manager.wait(owner)).state == 'cancelled'
        assert not entered.is_set()
        with sessions() as session:
            assert session.get(CoordinatorTicket, owner.ticket_id).state == 'released'
        await manager.shutdown()

    asyncio.run(asyncio.wait_for(scenario(), 5))
