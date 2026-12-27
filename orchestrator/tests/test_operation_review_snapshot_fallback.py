import asyncio
import uuid

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch.resource_coordinator import ManagerGuard


@pytest.fixture
def sessions(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'operations.db'}")
    Base.metadata.create_all(engine)
    yield make_session_factory(engine)
    engine.dispose()


async def check_finalized(manager, sessions, identity, state):
    outcome = await asyncio.wait_for(manager.wait(identity), 5)
    assert outcome.state == state
    with sessions() as session:
        assert session.get(Operation, identity.operation_id).state == state
        assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
    following = await manager.register(identity.resource_id)
    assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
    assert (await asyncio.wait_for(manager.wait(following), 5)).state == 'succeeded'
    await asyncio.wait_for(manager.shutdown(), 5)
    return outcome


def test_unprintable_exception_with_hostile_metaclass(sessions):
    class Meta(type):
        def __getattribute__(cls, name):
            if name == '__name__':
                raise RuntimeError('name unavailable')
            return super().__getattribute__(name)

    class BadError(Exception, metaclass=Meta):
        def __str__(self):
            raise RuntimeError('message unavailable')

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)

        async def execute(_ctx):
            raise BadError()

        assert (await manager.start(identity, execute)).acquired
        outcome = await check_finalized(manager, sessions, identity, 'failed')
        assert outcome.error == 'error message unavailable'

    asyncio.run(scenario())


def test_mutated_result_does_not_change_snapshot(sessions, monkeypatch):
    original = ManagerGuard.run_guarded_transaction
    value = {'nested': [1]}

    async def intercept(self, session_factory, identity, callback):
        if callback.__name__ == 'finish' and value['nested'] == [1]:
            value['nested'].append(object())
        return await original(self, session_factory, identity, callback)

    monkeypatch.setattr(ManagerGuard, 'run_guarded_transaction', intercept)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)

        async def execute(_ctx):
            return value

        assert (await manager.start(identity, execute)).acquired
        outcome = await check_finalized(manager, sessions, identity, 'succeeded')
        assert len(value['nested']) == 2
        assert outcome.result == {'nested': [1]}

    asyncio.run(scenario())
