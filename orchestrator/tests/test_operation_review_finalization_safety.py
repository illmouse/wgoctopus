import asyncio
import uuid

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager


@pytest.fixture
def sessions(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'operations.db'}")
    Base.metadata.create_all(engine)
    yield make_session_factory(engine)
    engine.dispose()


@pytest.mark.parametrize('signal', [SystemExit, KeyboardInterrupt])
def test_self_cancel_preserves_signal(sessions, signal):
    identities = []
    raised = signal('signal')

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        identities.append(identity)

        async def execute(_ctx):
            asyncio.current_task().cancel()
            raise raised

        assert (await manager.start(identity, execute)).acquired
        await manager.wait(identity)

    with pytest.raises(signal) as captured:
        asyncio.run(scenario())
    assert captured.value is raised
    identity = identities[0]
    with sessions() as session:
        assert session.get(Operation, identity.operation_id).state == 'interrupted'
        assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'


def test_hostile_class_property_finalizes(sessions):
    class BadClass(Exception):
        @property
        def __class__(self):
            raise RuntimeError('hostile class')

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)

        async def execute(_ctx):
            raise BadClass('original')

        assert (await manager.start(identity, execute)).acquired
        assert (await manager.wait(identity)).state == 'failed'
        with sessions() as session:
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
        following = await manager.register(resource)
        assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(following)).state == 'succeeded'
        await manager.shutdown()

    asyncio.run(scenario())


def test_self_cancel_cleanup_is_not_cancelled_again(sessions):
    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        entered, resume = asyncio.Event(), asyncio.Event()

        async def execute(_ctx):
            try:
                asyncio.current_task().cancel()
                await asyncio.sleep(0)
            finally:
                entered.set()
                await resume.wait()

        assert (await manager.start(identity, execute)).acquired
        await asyncio.wait_for(entered.wait(), 5)
        assert await manager.cancel(identity)
        with sessions() as session:
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'active'
        following = await manager.register(resource)
        assert not (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
        resume.set()
        assert (await asyncio.wait_for(manager.wait(identity), 5)).state == 'cancelled'
        assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(following)).state == 'succeeded'
        await manager.shutdown()

    asyncio.run(scenario())


def test_classifier_failure_still_releases(sessions, monkeypatch):
    from wgoctopus_orch import operation_manager

    failure = RuntimeError('classifier failed')

    def broken_classifier(exc):
        raise failure

    monkeypatch.setattr(operation_manager, '_has_external', broken_classifier)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)

        async def execute(_ctx):
            raise ValueError('executor failed')

        assert (await manager.start(identity, execute)).acquired
        with pytest.raises(RuntimeError, match='classifier failed') as captured:
            await manager.wait(identity)
        assert captured.value is failure
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == 'interrupted'
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
        following = await manager.register(resource)
        assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(following)).state == 'succeeded'

    asyncio.run(scenario())
