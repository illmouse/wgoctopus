import asyncio
from dataclasses import replace
from threading import Event

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import resource_coordinator as c
from wgoctopus_orch.models import CoordinatorResource, CoordinatorTicket


@pytest.fixture
def store(tmp_path):
    engine = create_engine(f'sqlite:///{tmp_path}/manager.db')
    CoordinatorResource.__table__.create(engine)
    CoordinatorTicket.__table__.create(engine)
    with engine.begin() as conn:
        for table in ('fake_operation', 'fake_cleanup'):
            conn.execute(text(f'CREATE TABLE {table} (resource_id TEXT PRIMARY KEY, '
                              'ticket_id TEXT, operation_id TEXT, attempt_id TEXT, confirmed INTEGER)'))
    yield engine, sessionmaker(engine, expire_on_commit=False)
    engine.dispose()


class DurableManager:
    def __init__(self, factory, owner):
        self.factory, self.owner = factory, owner

    def finish(self, session):
        assert c.release(session, self.owner)
        for table in ('fake_operation', 'fake_cleanup'):
            session.execute(text(f'INSERT INTO {table} VALUES '
                                 '(:resource_id, :ticket_id, :operation_id, :attempt_id, 1)'),
                            vars(self.owner))

    async def safe(self, resource_id):
        with self.factory() as session:
            ticket = session.get(CoordinatorTicket, self.owner.ticket_id)
            rows = [session.execute(text(f'SELECT * FROM {table} WHERE resource_id=:r'),
                                    {'r': resource_id}).mappings().one_or_none()
                    for table in ('fake_operation', 'fake_cleanup')]
            expected = vars(self.owner)
            return bool(resource_id == self.owner.resource_id and ticket is not None
                        and ticket.state == 'released'
                        and all(getattr(ticket, k) == v for k, v in expected.items())
                        and all(row is not None and row['confirmed'] == 1
                                and all(row[k] == v for k, v in expected.items()) for row in rows))


def prepare(factory):
    owner = c.Identity('resource', 'owner', 'op', 'attempt')
    waiter = c.Identity('resource', 'waiter', 'op2', 'attempt2')
    with factory() as session:
        c.begin(session)
        c.enqueue(session, owner)
        c.enqueue(session, waiter)
        assert c.claim(session, owner).acquired
        session.commit()
    return owner, waiter


async def blocked(guard, factory, waiter):
    with pytest.raises(c.IndeterminateResource):
        await guard.run_transaction(factory, waiter.resource_id, lambda s: c.claim(s, waiter))


def test_guarded_worker_atomic_release_and_claim(store):
    engine, factory = store
    owner, waiter = prepare(factory)
    manager = DurableManager(factory, owner)
    entered, proceed = Event(), Event()
    saved = []
    original_commit = engine.dialect.do_commit

    def delayed_commit(connection):
        entered.set()
        assert proceed.wait(5)
        original_commit(connection)

    async def exercise():
        guard = c.manager_guard(owner.resource_id)
        assert await guard.reconcile(lambda _: asyncio.sleep(0, result=True))

        def finish(session, operations):
            saved.append(operations)
            assert operations.release()
            for table in ('fake_operation', 'fake_cleanup'):
                session.execute(text(f'INSERT INTO {table} VALUES '
                                     '(:resource_id, :ticket_id, :operation_id, :attempt_id, 1)'),
                                vars(owner))

        engine.dialect.do_commit = delayed_commit
        try:
            task = asyncio.create_task(guard.run_guarded_transaction(factory, owner, finish))
            assert await asyncio.to_thread(entered.wait, 5)
            competing = asyncio.create_task(guard.run_guarded_transaction(
                factory, waiter, lambda session, operations: operations.claim()))
            await asyncio.sleep(0.02)
            assert not competing.done()
            proceed.set()
            await task
            assert (await competing).acquired
        finally:
            proceed.set()
            engine.dialect.do_commit = original_commit
        with pytest.raises(RuntimeError, match='no longer active'):
            saved[0].release()
        with pytest.raises(ValueError, match='another resource'):
            await guard.run_guarded_transaction(factory, replace(owner, resource_id='other'), finish)
        with pytest.raises(c.AlreadyActive):
            await guard.run_guarded_transaction(factory, waiter, lambda session, ops: ops.claim())
        with pytest.raises(c.IndeterminateResource):
            await guard.run_guarded_transaction(factory, waiter, lambda session, ops: ops.claim())

    asyncio.run(exercise())
    assert asyncio.run(manager.safe(owner.resource_id))


def test_atomic_release_rollback(store):
    _, factory = store
    owner, waiter = prepare(factory)
    manager = DurableManager(factory, owner)

    async def exercise():
        guard = c.ManagerGuard(owner.resource_id)
        assert await guard.reconcile(lambda _: asyncio.sleep(0, result=True))

        def fail(session, operations):
            assert operations.release()
            session.execute(text('INSERT INTO fake_operation VALUES '
                                 '(:resource_id, :ticket_id, :operation_id, :attempt_id, 1)'),
                            vars(owner))
            raise RuntimeError('after writes')

        with pytest.raises(RuntimeError, match='after writes'):
            await guard.run_guarded_transaction(factory, owner, fail)
        assert not await guard.reconcile(manager.safe)
        await blocked(guard, factory, waiter)

    asyncio.run(exercise())
    with factory() as session:
        assert session.get(CoordinatorTicket, owner.ticket_id).state == 'active'
        for table in ('fake_operation', 'fake_cleanup'):
            assert session.scalar(text(f'SELECT count(*) FROM {table}')) == 0


def test_lost_ack_restart_and_competing_claim(store, monkeypatch):
    engine, factory = store
    owner, waiter = prepare(factory)
    manager = DurableManager(factory, owner)
    entered, proceed = Event(), Event()
    original_commit = engine.dialect.do_commit

    def lost_ack(connection):
        original_commit(connection)
        raise ConnectionError('lost ACK')

    async def exercise():
        guard = c.ManagerGuard(owner.resource_id)
        assert await guard.reconcile(lambda _: asyncio.sleep(0, result=True))

        def finish(session):
            manager.finish(session)
            entered.set()
            assert proceed.wait(5)

        with monkeypatch.context() as patch:
            patch.setattr(engine.dialect, 'do_commit', lost_ack)
            release = asyncio.create_task(guard.run_transaction(factory, owner.resource_id, finish))
            try:
                assert await asyncio.to_thread(entered.wait, 5)
                claim = asyncio.create_task(guard.run_transaction(
                    factory, waiter.resource_id, lambda s: c.claim(s, waiter)))
                await asyncio.sleep(0.02)
                assert not claim.done()
            finally:
                proceed.set()
            with pytest.raises(ConnectionError, match='lost ACK'):
                await release
            with pytest.raises(c.IndeterminateResource):
                await claim

        fresh = c.ManagerGuard(owner.resource_id)
        await blocked(fresh, factory, waiter)
        assert not await fresh.reconcile(DurableManager(factory, replace(owner, attempt_id='wrong')).safe)
        await blocked(fresh, factory, waiter)
        assert await fresh.reconcile(manager.safe)
        assert (await fresh.run_transaction(factory, waiter.resource_id,
                                            lambda s: c.claim(s, waiter))).acquired

    asyncio.run(exercise())
    with factory() as session:
        assert session.get(CoordinatorTicket, owner.ticket_id).state == 'released'
        assert session.get(CoordinatorTicket, waiter.ticket_id).state == 'active'
        for table in ('fake_operation', 'fake_cleanup'):
            assert session.scalar(text(f'SELECT count(*) FROM {table}')) == 1


@pytest.mark.parametrize('fault', ['missing_operation', 'missing_cleanup', 'identity', 'unknown', 'error'])
def test_recovery_fails_closed(store, fault):
    engine, factory = store
    owner, waiter = prepare(factory)
    manager = DurableManager(factory, owner)
    with factory() as session:
        c.begin(session)
        manager.finish(session)
        session.commit()
    with engine.begin() as conn:
        if fault == 'missing_operation':
            conn.execute(text('DELETE FROM fake_operation'))
        elif fault == 'missing_cleanup':
            conn.execute(text('DELETE FROM fake_cleanup'))
        elif fault == 'identity':
            conn.execute(text("UPDATE fake_cleanup SET operation_id='other'"))

    async def exercise():
        guard = c.ManagerGuard(owner.resource_id)

        async def check(resource):
            if fault == 'unknown':
                return None
            if fault == 'error':
                raise RuntimeError('recovery failed')
            return await manager.safe(resource)

        if fault == 'error':
            with pytest.raises(RuntimeError, match='recovery failed'):
                await guard.reconcile(check)
        else:
            assert not await guard.reconcile(check)
        await blocked(guard, factory, waiter)
        with factory() as session:
            assert session.get(CoordinatorTicket, waiter.ticket_id).state == 'waiting'

    asyncio.run(exercise())
