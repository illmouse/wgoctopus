import asyncio
import uuid

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager


def test_overridden_group_attributes_release_and_admit(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'group.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    class BadGroup(BaseExceptionGroup):
        @property
        def message(self):
            raise ValueError('message override')

        @property
        def exceptions(self):
            raise ValueError('exceptions override')

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)

        async def execute(_ctx):
            raise BadGroup('original', [RuntimeError('bad'), asyncio.CancelledError()])

        assert (await manager.start(identity, execute)).acquired
        assert (await manager.wait(identity)).state == 'failed'
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == 'failed'
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
        following = await manager.register(resource)
        assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(following)).state == 'succeeded'
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


@pytest.mark.parametrize('signal', [SystemExit, KeyboardInterrupt])
def test_direct_signal_survives_asyncio_run_after_release(tmp_path, signal):
    engine = make_engine(f"sqlite:///{tmp_path / 'signal.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    resource = str(uuid.uuid4())
    identities = []
    raised = signal('signal')

    async def scenario():
        manager = OperationManager(sessions)
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        identities.append(identity)

        async def execute(_ctx):
            raise raised

        assert (await manager.start(identity, execute)).acquired
        await manager.wait(identity)

    try:
        with pytest.raises(signal) as captured:
            asyncio.run(scenario())
        assert captured.value is raised
        identity = identities[0]
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == 'interrupted'
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'

        async def subsequent():
            manager = OperationManager(sessions)
            await manager.recover_resource(resource)
            following = await manager.register(resource)
            assert (await manager.start(following, lambda ctx: asyncio.sleep(0))).acquired
            assert (await manager.wait(following)).state == 'succeeded'
            await manager.shutdown()

        asyncio.run(subsequent())
    finally:
        engine.dispose()
