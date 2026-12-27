import asyncio
import threading
import uuid

import pytest

from wgoctopus_orch import resource_coordinator as fifo
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager


@pytest.mark.parametrize('external', [False, True])
def test_broken_derive_finalizes(tmp_path, external):
    engine = make_engine(f"sqlite:///{tmp_path / 'derive.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    class Signal(BaseException):
        pass

    class BrokenGroup(BaseExceptionGroup):
        def derive(self, exceptions):
            raise RuntimeError('derive called')

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        exc = BrokenGroup('broken', [RuntimeError('bad'), Signal() if external else asyncio.CancelledError()])

        async def execute(_ctx):
            raise exc

        assert (await manager.start(identity, execute)).acquired
        if external:
            with pytest.raises(BrokenGroup) as raised:
                await manager.wait(identity)
            assert raised.value is exc
        else:
            assert (await manager.wait(identity)).state == 'failed'
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == ('interrupted' if external else 'failed')
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
        following = await manager.register(resource)
        assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(following)).state == 'succeeded'
        if external:
            with pytest.raises(RuntimeError, match='shutdown failed'):
                await manager.shutdown()
        else:
            await manager.shutdown()
        await OperationManager(sessions).recover_resource(resource)

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_cancel_waiting_during_start(tmp_path, monkeypatch):
    engine = make_engine(f"sqlite:///{tmp_path / 'race.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    entered, resume = threading.Event(), threading.Event()
    original = fifo.claim

    def blocking(session, identity):
        result = original(session, identity)
        if not result.acquired:
            entered.set()
            assert resume.wait(5)
        return result

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        first = await manager.register(resource)
        stop = asyncio.Event()
        assert (await manager.start(first, lambda ctx: stop.wait())).acquired
        waiting = await manager.register(resource)
        monkeypatch.setattr(fifo, 'claim', blocking)
        starting = asyncio.create_task(manager.start(waiting, lambda ctx: asyncio.sleep(0)))
        assert await asyncio.to_thread(entered.wait, 5)
        cancelling = asyncio.create_task(manager.cancel(waiting))
        await asyncio.sleep(0)
        resume.set()
        assert not (await starting).acquired
        assert await cancelling
        assert waiting not in manager._registered
        with sessions() as session:
            assert session.get(Operation, waiting.operation_id).state == 'cancelled'
            assert session.get(CoordinatorTicket, waiting.ticket_id).state == 'cancelled'
        stop.set()
        assert (await manager.wait(first)).state == 'succeeded'
        following = await manager.register(resource)
        assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(following)).state == 'succeeded'
        await manager.shutdown()
        await OperationManager(sessions).recover_resource(resource)

    try:
        asyncio.run(scenario())
    finally:
        resume.set()
        engine.dispose()


@pytest.mark.parametrize('kind', ['ordinary', 'cancelled', 'external'])
def test_deep_exception_group_finalizes(tmp_path, kind):
    import sys

    engine = make_engine(f"sqlite:///{tmp_path / 'deep.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    class Signal(BaseException):
        pass

    class BrokenGroup(BaseExceptionGroup):
        def derive(self, exceptions):
            raise AssertionError('derive called')

    leaf = {'ordinary': RuntimeError('deep failure'),
            'cancelled': asyncio.CancelledError(), 'external': Signal()}[kind]
    exc = leaf
    for _ in range(sys.getrecursionlimit() + 100):
        exc = BrokenGroup('deep', [exc])

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)

        async def execute(_ctx):
            raise exc

        assert (await manager.start(identity, execute)).acquired
        if kind == 'external':
            with pytest.raises(BrokenGroup) as raised:
                await manager.wait(identity)
            assert raised.value is exc
        else:
            assert (await manager.wait(identity)).state == {
                'ordinary': 'failed', 'cancelled': 'cancelled'
            }[kind]
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == {
                'ordinary': 'failed', 'cancelled': 'cancelled', 'external': 'interrupted'
            }[kind]
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
        following = await manager.register(resource)
        assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(following)).state == 'succeeded'
        if kind == 'external':
            with pytest.raises(RuntimeError, match='shutdown failed'):
                await manager.shutdown()
        else:
            await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
