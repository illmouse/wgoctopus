import asyncio
import threading
import uuid

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch import resource_coordinator as fifo


def test_exception_group_and_bad_encode_finalize(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'group.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    class BadString(str):
        def encode(self, *args, **kwargs):
            raise RuntimeError('broken encode')

    class BadError(Exception):
        def __str__(self):
            return BadString('message')

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        for exc in (BaseExceptionGroup('mixed', [asyncio.CancelledError(), RuntimeError('bad')]), BadError()):
            identity = await manager.register(resource)
            async def work(_ctx):
                raise exc
            assert (await manager.start(identity, work)).acquired
            result = await manager.wait(identity)
            assert result.state == 'failed'
            assert result.error == ('message' if isinstance(exc, BadError) else 'mixed (1 sub-exception)')
            with sessions() as session:
                assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
                assert session.get(Operation, identity.operation_id).state == 'failed'
            await asyncio.sleep(0)
            assert identity not in manager._registered
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_cancel_caller_after_transaction_started(tmp_path, monkeypatch):
    engine = make_engine(f"sqlite:///{tmp_path / 'cancel.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    entered, proceed = threading.Event(), threading.Event()
    original = fifo.cancel_waiting

    def blocking(session, identity):
        entered.set()
        assert proceed.wait(5)
        return original(session, identity)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        monkeypatch.setattr(fifo, 'cancel_waiting', blocking)
        task = asyncio.create_task(manager.cancel(identity))
        assert await asyncio.to_thread(entered.wait, 5)
        task.cancel()
        proceed.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert identity not in manager._registered
        assert (await manager.wait(identity)).state == 'cancelled'
        await manager.recover_resource(resource)
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        proceed.set()
        engine.dispose()


def test_system_exception_group_is_released_and_propagated(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'system.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    class SystemSignal(BaseException):
        pass

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)

        async def work(_ctx):
            raise BaseExceptionGroup('external', [SystemSignal(), RuntimeError('failure')])

        assert (await manager.start(identity, work)).acquired
        with pytest.raises(BaseExceptionGroup) as raised:
            await manager.wait(identity)
        assert raised.value.subgroup(SystemSignal) is not None
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == 'interrupted'
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
        with pytest.raises(RuntimeError, match='shutdown failed'):
            await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
