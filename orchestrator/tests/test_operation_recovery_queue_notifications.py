import asyncio
import threading
import uuid

import pytest
from sqlalchemy.orm import Session

from wgoctopus_orch import resource_coordinator as fifo
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket
from wgoctopus_orch.operation_manager import OperationManager


@pytest.mark.parametrize('failure', [None, 'before', 'after'])
@pytest.mark.parametrize('cancel', [False, True])
def test_recovery_notifies_waiters_after_transaction(tmp_path, failure, cancel):
    engine = make_engine(f"sqlite:///{tmp_path / 'recovery.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    entered, release = threading.Event(), threading.Event()

    class BarrierSession(Session):
        def commit(self):
            entered.set()
            if not release.wait(5):
                raise TimeoutError('commit barrier timed out')
            if failure == 'before':
                raise OSError('recovery failed')
            super().commit()
            if failure == 'after':
                raise OSError('recovery failed')

    async def scenario():
        resource = str(uuid.uuid4())
        original = OperationManager(sessions)
        await original.recover_resource(resource)
        identity = await original.register(resource)
        manager = OperationManager(lambda: BarrierSession(bind=engine))
        version = manager.queue_version(resource)
        waiters = [asyncio.create_task(manager.wait_queue_change(resource, version)) for _ in range(3)]
        await asyncio.sleep(0)
        recovery = asyncio.create_task(manager.recover_resource(resource))
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            if cancel:
                recovery.cancel()
                await asyncio.sleep(0)
                assert not recovery.done()
            release.set()
            if cancel:
                with pytest.raises(asyncio.CancelledError):
                    await recovery
            elif failure:
                with pytest.raises(OSError, match='recovery failed'):
                    await recovery
            else:
                assert await recovery
            if failure:
                for waiter in waiters:
                    with pytest.raises(RuntimeError, match='queue finalization failed') as exc:
                        await asyncio.wait_for(waiter, 3)
                    assert isinstance(exc.value.__cause__, OSError)
            else:
                assert all(v > version for v in await asyncio.wait_for(asyncio.gather(*waiters), 3))
            if failure or cancel:
                with pytest.raises(fifo.IndeterminateResource):
                    await fifo.manager_guard(resource).run_transaction(sessions, resource, lambda session: None)
            with sessions() as session:
                state = session.get(CoordinatorTicket, identity.ticket_id).state
                assert state == ('waiting' if failure == 'before' else 'cancelled')
            manager.sessions = sessions
            assert await manager.recover_resource(resource)
            assert await manager.wait_queue_change(resource, version) > version
        finally:
            release.set()
            await asyncio.gather(recovery, *waiters, return_exceptions=True)

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
