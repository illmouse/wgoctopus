import asyncio
import uuid

import pytest

from wgoctopus_orch import resource_coordinator as fifo
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, CoordinatorTicket, Operation
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch.operation_store import transition_operation


def test_recovery_releases_active_and_cancels_waiting(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'recovery.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        resource = str(uuid.uuid4())
        manager = OperationManager(sessions)
        assert await manager.recover_resource(resource)
        active = await manager.register(resource)
        waiting = await manager.register(resource)
        with sessions() as session:
            fifo.begin(session)
            assert fifo.claim(session, active).acquired
            transition_operation(session, active.operation_id, active.attempt_id, 'queued', 'running')
            session.commit()
        restarted = OperationManager(sessions)
        assert await restarted.recover_resource(resource)
        assert await restarted.recover_resource(resource)
        with sessions() as session:
            assert session.get(Operation, active.operation_id).state == 'interrupted'
            assert session.get(Operation, waiting.operation_id).state == 'cancelled'
            assert session.get(CoordinatorTicket, active.ticket_id).state == 'released'
            assert session.get(CoordinatorTicket, waiting.ticket_id).state == 'cancelled'
        new = await restarted.register(resource)
        async def work(_ctx):
            return 'new'
        assert (await restarted.start(new, work)).acquired
        assert (await restarted.wait(new)).result == 'new'
        await restarted.shutdown()

    asyncio.run(scenario())
    engine.dispose()


def test_shutdown_cancels_unstarted_and_blocked_queue(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'queued.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        assert await manager.recover_resource(resource)
        active = await manager.register(resource)
        blocked = await manager.register(resource)
        unstarted = await manager.register(resource)
        started = asyncio.Event()

        async def work(ctx):
            started.set()
            await ctx.wait_cancel()
            assert ctx.acknowledge_cancel()
            raise asyncio.CancelledError

        assert (await manager.start(active, work)).acquired
        await started.wait()
        assert not (await manager.start(blocked, work)).acquired
        await manager.shutdown()
        with sessions() as session:
            for identity in (active, blocked, unstarted):
                assert session.get(Operation, identity.operation_id).state == 'cancelled'
                ticket = session.get(CoordinatorTicket, identity.ticket_id)
                assert ticket.state == ('released' if identity == active else 'cancelled')

    asyncio.run(scenario())
    engine.dispose()


@pytest.mark.parametrize('action', ['register', 'cancel', 'finish'])
def test_database_loss_quarantines_resource(tmp_path, action):
    engine = make_engine(f"sqlite:///{tmp_path / 'loss.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        assert await manager.recover_resource(resource)
        identity = await manager.register(resource)
        started, release = asyncio.Event(), asyncio.Event()

        async def work(_ctx):
            started.set()
            await release.wait()

        if action == 'finish':
            assert (await manager.start(identity, work)).acquired
            await started.wait()
        def unavailable():
            raise OSError('database unavailable')
        manager.sessions = unavailable
        with pytest.raises(OSError, match='database unavailable'):
            if action == 'register':
                await manager.register(resource)
            elif action == 'cancel':
                await manager.cancel(identity)
            else:
                release.set()
                await manager.wait(identity)
        manager.sessions = sessions
        with pytest.raises(fifo.IndeterminateResource):
            await manager.register(resource)
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == (
                'running' if action == 'finish' else 'queued'
            )
            assert session.get(CoordinatorTicket, identity.ticket_id).state == (
                'active' if action == 'finish' else 'waiting'
            )

    asyncio.run(scenario())
    engine.dispose()


def test_shutdown_waits_for_cleanup_and_rejects_work(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'shutdown.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        resource = str(uuid.uuid4())
        manager = OperationManager(sessions)
        assert await manager.recover_resource(resource)
        identity = await manager.register(resource)
        started, cleanup = asyncio.Event(), asyncio.Event()

        async def work(ctx):
            started.set()
            try:
                await ctx.wait_cancel()
                assert ctx.acknowledge_cancel()
                raise asyncio.CancelledError
            finally:
                await asyncio.sleep(0)
                cleanup.set()

        assert (await manager.start(identity, work)).acquired
        await started.wait()
        await manager.shutdown()
        assert cleanup.is_set()
        with sessions() as session:
            assert session.get(Operation, identity.operation_id).state == 'cancelled'
        with pytest.raises(RuntimeError, match='shutting down'):
            await manager.register(resource)

    asyncio.run(scenario())
    engine.dispose()


def test_recovery_rejects_manager_with_registered_work(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'fresh.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        assert await manager.recover_resource(resource)
        await manager.register(resource)
        with pytest.raises(RuntimeError, match='fresh manager'):
            await manager.recover_resource(resource)

    asyncio.run(scenario())
    engine.dispose()


@pytest.mark.parametrize('cancel_caller', [False, True])
def test_shutdown_waits_for_inflight_registration_commit(tmp_path, cancel_caller):
    import threading
    from sqlalchemy import event, select
    from sqlalchemy.orm import Session

    engine = make_engine(f"sqlite:///{tmp_path / 'inflight.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    entered, release = threading.Event(), threading.Event()

    async def scenario():
        resource = str(uuid.uuid4())
        manager = OperationManager(sessions)
        assert await manager.recover_resource(resource)

        def pause_commit(session):
            if session.bind is engine and not entered.is_set():
                entered.set()
                if not release.wait(5):
                    raise RuntimeError('commit pause timed out')

        event.listen(Session, 'before_commit', pause_commit)
        try:
            registration = asyncio.create_task(manager.register(resource))
            assert await asyncio.to_thread(entered.wait, 5)
            if cancel_caller:
                registration.cancel()
            shutdown = asyncio.create_task(manager.shutdown())
            await asyncio.sleep(0)
            assert not shutdown.done()
            release.set()
            if cancel_caller:
                with pytest.raises(asyncio.CancelledError):
                    await registration
            else:
                with pytest.raises(RuntimeError, match='shutting down'):
                    await registration
            await shutdown
            with sessions() as session:
                operation = session.scalars(select(Operation)).one()
                ticket = session.scalars(select(CoordinatorTicket)).one()
                assert operation.state == 'cancelled'
                assert ticket.state == 'cancelled'
        finally:
            release.set()
            event.remove(Session, 'before_commit', pause_commit)

    asyncio.run(scenario())
    engine.dispose()


def test_shutdown_reports_registration_failure(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'registration-failure.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def scenario():
        resource = str(uuid.uuid4())
        manager = OperationManager(sessions)
        assert await manager.recover_resource(resource)

        def unavailable():
            raise OSError('database unavailable')

        manager.sessions = unavailable
        with pytest.raises(OSError, match='database unavailable'):
            await manager.register(resource)
        manager.sessions = sessions
        with pytest.raises(RuntimeError, match='operation shutdown failed'):
            await manager.shutdown()
        with pytest.raises(fifo.IndeterminateResource):
            await fifo.manager_guard(resource).run_transaction(sessions, resource, lambda session: None)

    asyncio.run(scenario())
    engine.dispose()


def test_repeated_registration_cancellation_waits_for_commit_and_cleanup(tmp_path):
    import threading
    from sqlalchemy import event, select
    from sqlalchemy.orm import Session

    engine = make_engine(f"sqlite:///{tmp_path / 'repeated-cancel.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    entered, release = threading.Event(), threading.Event()

    async def scenario():
        manager = OperationManager(sessions)
        resource = str(uuid.uuid4())
        assert await manager.recover_resource(resource)

        def pause_commit(session):
            if session.bind is engine and not entered.is_set():
                entered.set()
                if not release.wait(5):
                    raise RuntimeError('commit pause timed out')

        event.listen(Session, 'before_commit', pause_commit)
        try:
            registration = asyncio.create_task(manager.register(resource))
            assert await asyncio.to_thread(entered.wait, 5)
            registration.cancel()
            await asyncio.sleep(0)
            registration.cancel()
            await asyncio.sleep(0)
            assert not registration.done()
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await registration
            with sessions() as session:
                assert session.scalars(select(Operation)).one().state == 'cancelled'
                assert session.scalars(select(CoordinatorTicket)).one().state == 'cancelled'
            await manager.shutdown()
        finally:
            release.set()
            event.remove(Session, 'before_commit', pause_commit)

    asyncio.run(scenario())
    engine.dispose()
