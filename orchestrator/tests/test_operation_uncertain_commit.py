import asyncio
import uuid

import pytest
from sqlalchemy.orm import Session

from wgoctopus_orch import resource_coordinator as fifo
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager


@pytest.mark.parametrize('after_commit', [False, True])
def test_recovery_retry_after_unknown_commit(tmp_path, after_commit):
    engine = make_engine(f"sqlite:///{tmp_path / 'retry.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    class UncertainSession(Session):
        def commit(self):
            if after_commit:
                super().commit()
            raise OSError('commit acknowledgement lost')

    def uncertain_sessions():
        return UncertainSession(bind=engine)

    async def scenario():
        resource = str(uuid.uuid4())
        original = OperationManager(sessions)
        await original.recover_resource(resource)
        identity = await original.register(resource)
        recovering = OperationManager(uncertain_sessions)
        with pytest.raises(OSError, match='acknowledgement lost'):
            await recovering.recover_resource(resource)
        with pytest.raises(fifo.IndeterminateResource):
            await fifo.manager_guard(resource).run_transaction(sessions, resource, lambda session: None)
        recovering.sessions = sessions
        assert await recovering.recover_resource(resource)
        assert await recovering.recover_resource(resource)
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == 'cancelled'
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'cancelled'

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_shutdown_database_failure_still_waits_for_local_cleanup(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'shutdown-loss.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        resource = str(uuid.uuid4())
        manager = OperationManager(sessions)
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        started, cleaned = asyncio.Event(), asyncio.Event()

        async def work(ctx):
            started.set()
            try:
                await ctx.wait_cancel()
                assert ctx.acknowledge_cancel()
                raise asyncio.CancelledError
            finally:
                cleaned.set()

        await manager.start(identity, work)
        await started.wait()

        def unavailable():
            raise OSError('database unavailable')

        manager.sessions = unavailable
        with pytest.raises(RuntimeError, match='operation shutdown failed'):
            await manager.shutdown()
        assert cleaned.is_set()
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == 'running'
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'active'
        replacement = OperationManager(sessions)
        assert await replacement.recover_resource(resource)
        assert (await replacement.wait(identity)).state == 'interrupted'

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
