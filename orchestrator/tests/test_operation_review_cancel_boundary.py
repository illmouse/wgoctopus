import asyncio
import threading
import uuid

import pytest
from sqlalchemy.orm import Session

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket
from wgoctopus_orch.operation_manager import OperationManager


@pytest.mark.parametrize('bad_message', [False, True])
def test_error_text_finalizes_and_releases(tmp_path, bad_message):
    engine = make_engine(f"sqlite:///{tmp_path / 'errors.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    class BadMessage(Exception):
        def __str__(self):
            raise asyncio.CancelledError

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)

        async def execute(_ctx):
            if bad_message:
                raise BadMessage()
            raise RuntimeError(chr(0xDCFF))

        assert (await manager.start(identity, execute)).acquired
        result = await manager.wait(identity)
        assert result.state == 'failed'
        assert result.error == ('error message unavailable' if bad_message else r'\udcff')
        with sessions() as session:
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'released'
        next_identity = await manager.register(resource)
        assert (await manager.start(next_identity, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(next_identity)).state == 'succeeded'
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_cancel_caller_during_commit_does_not_quarantine(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'cancel.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    entered, resume = threading.Event(), threading.Event()

    class BlockingSession(Session):
        def commit(self):
            entered.set()
            assert resume.wait(5)
            super().commit()

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        manager.sessions = lambda: BlockingSession(bind=engine)
        task = asyncio.create_task(manager.cancel(identity))
        assert await asyncio.to_thread(entered.wait, 5)
        task.cancel()
        resume.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        manager.sessions = sessions
        assert (await manager.wait(identity)).state == 'cancelled'
        with sessions() as session:
            assert session.get(CoordinatorTicket, identity.ticket_id).state == 'cancelled'
        next_identity = await manager.register(resource)
        assert (await manager.start(next_identity, lambda ctx: asyncio.sleep(0))).acquired
        assert (await manager.wait(next_identity)).state == 'succeeded'
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        resume.set()
        engine.dispose()
