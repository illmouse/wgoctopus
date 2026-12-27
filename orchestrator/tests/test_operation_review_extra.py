import asyncio
import uuid

import pytest
from sqlalchemy.orm import Session

from wgoctopus_orch import resource_coordinator as fifo
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager


def test_claim_task_creation_failure(tmp_path, monkeypatch):
    engine = make_engine(f"sqlite:///{tmp_path / 'task.db'}")
    Base.metadata.create_all(engine)

    async def scenario():
        manager = OperationManager(make_session_factory(engine))
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        identity = await manager.register(resource)
        original = asyncio.create_task
        calls = 0

        def fail_second(coro, *args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError('task creation failed')
            return original(coro, *args, **kwargs)

        async def work(_ctx):
            pytest.fail('executor must not run')

        with monkeypatch.context() as patch:
            patch.setattr(asyncio, 'create_task', fail_second)
            with pytest.raises(RuntimeError, match='task creation failed'):
                await manager.start(identity, work)
        await asyncio.sleep(0)
        assert await manager.status(identity) is fifo.Status.UNKNOWN
        assert await manager.cancel(identity)
        assert (await manager.wait(identity)).state == 'cancelled'
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_repeated_cancel_waits_for_cleanup(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'cleanup.db'}")
    Base.metadata.create_all(engine)

    async def scenario():
        manager = OperationManager(make_session_factory(engine))
        resource = str(uuid.uuid4())
        await manager.recover_resource(resource)
        first = await manager.register(resource)
        second = await manager.register(resource)
        started, cleaning, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def work(ctx):
            started.set()
            try:
                await ctx.wait_cancel()
                assert ctx.acknowledge_cancel()
                raise asyncio.CancelledError
            finally:
                cleaning.set()
                await release.wait()

        assert (await manager.start(first, work)).acquired
        await started.wait()
        await manager.cancel(first)
        await cleaning.wait()
        await manager.cancel(first)
        assert not (await manager.start(second, work)).acquired
        release.set()
        assert (await manager.wait(first)).state == 'cancelled'
        await manager.cancel(second)
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


@pytest.mark.parametrize('phase', ['register', 'claim', 'cancel', 'finish'])
@pytest.mark.parametrize('after_commit', [False, True])
def test_unknown_commit_blocks_admission_and_recovers(tmp_path, phase, after_commit):
    engine = make_engine(f"sqlite:///{tmp_path / 'uncertain.db'}")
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
        manager = OperationManager(sessions)
        await manager.recover_resource(resource)
        identity = None if phase == 'register' else await manager.register(resource)
        executed = asyncio.Event()
        proceed = asyncio.Event()

        async def work(_ctx):
            executed.set()
            await proceed.wait()

        if phase == 'finish':
            assert (await manager.start(identity, work)).acquired
            await executed.wait()
        manager.sessions = uncertain_sessions
        if phase == 'register':
            with pytest.raises(OSError):
                await manager.register(resource)
        elif phase == 'claim':
            with pytest.raises(OSError):
                await manager.start(identity, work)
        elif phase == 'cancel':
            with pytest.raises(OSError):
                await manager.cancel(identity)
        else:
            proceed.set()
            with pytest.raises(OSError):
                await manager.wait(identity)
        assert executed.is_set() == (phase == 'finish')
        with sessions() as session:
            tickets = session.query(CoordinatorTicket).filter_by(resource_id=resource).all()
            if phase == 'register':
                assert len(tickets) == int(after_commit)
                expected = ('queued', 'waiting')
            else:
                assert len(tickets) == 1
                expected = {
                    'claim': ('running', 'active') if after_commit else ('queued', 'waiting'),
                    'cancel': ('cancelled', 'cancelled') if after_commit else ('queued', 'waiting'),
                    'finish': ('succeeded', 'released') if after_commit else ('running', 'active'),
                }[phase]
            for ticket in tickets:
                operation = session.get(Operation, ticket.operation_id)
                assert (operation.state, ticket.state) == expected
        manager.sessions = sessions
        with pytest.raises(fifo.IndeterminateResource):
            await manager.register(resource)
        replacement = OperationManager(sessions)
        assert await replacement.recover_resource(resource)
        with sessions() as session:
            tickets = session.query(CoordinatorTicket).filter_by(resource_id=resource).all()
            for ticket in tickets:
                operation = session.get(Operation, ticket.operation_id)
                assert ticket.state not in ('waiting', 'active')
                assert operation.state in ('cancelled', 'interrupted', 'succeeded')
        new = await replacement.register(resource)
        assert await replacement.cancel(new)

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
