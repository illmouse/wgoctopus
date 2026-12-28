import asyncio
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier, Event
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import resource_coordinator as c
from wgoctopus_orch.models import CoordinatorResource, CoordinatorTicket


@pytest.fixture
def postgres_url():
    raw = os.getenv("WGOCTOPUS_TEST_POSTGRES_URL")
    if not raw:
        pytest.skip("WGOCTOPUS_TEST_POSTGRES_URL not set")
    url = make_url(raw)
    if (url.get_backend_name() != "postgresql"
            or url.host not in ("localhost", "127.0.0.1", "::1")
            or not url.database or not url.database.startswith("test_") or url.query):
        pytest.fail("Test DSN must use localhost and a test_ database, without options")
    schema = f"wgoctopus_test_{uuid4().hex}"
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    try:
        yield url.update_query_dict({"options": f"-csearch_path={schema}"}).render_as_string(
            hide_password=False
        )
    finally:
        try:
            with engine.begin() as conn:
                conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        finally:
            engine.dispose()


@pytest.fixture(params=["sqlite", "postgresql"])
def factory(request, tmp_path):
    if request.param == "postgresql":
        url = request.getfixturevalue("postgres_url")
    else:
        url = f"sqlite:///{tmp_path}/queue.db"
    engine = create_engine(url)
    try:
        CoordinatorResource.__table__.create(engine)
        CoordinatorTicket.__table__.create(engine)
        yield sessionmaker(engine, expire_on_commit=False)
    finally:
        engine.dispose()


def identity(n, resource="r"):
    return c.Identity(resource, f"t{n}", f"o{n}", f"a{n}")


def run(factory, fn, *args):
    with factory() as s:
        c.begin(s)
        result = fn(s, *args)
        s.commit()
        return result


def test_fifo_cancel_and_stale(factory):
    a, b, d = (identity(n) for n in range(3))
    for i, t in enumerate((a, b, d), 1):
        assert run(factory, c.enqueue, t) == i
    assert not run(factory, c.claim, b).acquired
    assert run(factory, c.claim, a).acquired
    assert run(factory, c.claim, b).blocker == a
    assert not run(factory, c.release, replace(a, attempt_id="stale"))
    assert not run(factory, c.cancel_waiting, a)
    assert run(factory, c.cancel_waiting, b)
    assert run(factory, c.release, a)
    assert run(factory, c.claim, d).acquired
    assert not run(factory, c.release, a)


def test_concurrent_claim_and_other_resource(factory):
    a, b, other = identity(1), identity(2), identity(3, "other")
    for t in (a, b, other):
        run(factory, c.enqueue, t)
    barrier = Barrier(2)

    def attempt(t):
        barrier.wait()
        return run(factory, c.claim, t).acquired

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(attempt, (a, b)))
    assert results == [True, False]
    assert run(factory, c.claim, other).acquired


class FakeProvider:
    def __init__(self, value):
        self.value = value
        self.calls = []

    async def status(self, owner):
        self.calls.append(owner)
        return self.value


class FakeManager:
    def __init__(self, value=True):
        self.value = value
        self.calls = []

    async def safe(self, resource_id):
        self.calls.append(resource_id)
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


def test_reconcile_status(factory):
    a, b = identity(1), identity(2)
    for t in (a, b):
        run(factory, c.enqueue, t)
    run(factory, c.claim, a)
    provider = FakeProvider(c.Status.UNKNOWN)
    assert not asyncio.run(c.reconcile_blocker(factory, provider, a))
    assert run(factory, c.claim, b).blocker == a
    provider.value = c.Status.FINISHED
    assert asyncio.run(c.reconcile_blocker(factory, provider, a))
    assert run(factory, c.claim, b).acquired
    assert not asyncio.run(c.reconcile_blocker(factory, provider, a))
    assert run(factory, c.claim, b).acquired


def test_rollback_and_transaction_protocol(factory):
    a = identity(1)
    with factory() as s:
        with pytest.raises(RuntimeError):
            c.enqueue(s, a)
        c.begin(s)
        c.enqueue(s, a)
        s.rollback()
    with factory() as s:
        assert s.scalar(select(CoordinatorTicket)) is None
    assert run(factory, c.enqueue, a) == 1


def test_cancel_claim_race(factory):
    ticket = identity(1)
    run(factory, c.enqueue, ticket)
    barrier = Barrier(2)

    def cancel():
        barrier.wait()
        return run(factory, c.cancel_waiting, ticket)

    def claim():
        barrier.wait()
        return run(factory, c.claim, ticket).acquired

    with ThreadPoolExecutor(2) as pool:
        f1, f2 = pool.submit(cancel), pool.submit(claim)
        assert f1.result() != f2.result()


def test_uncertain_commit_requires_reconciliation(factory):
    a, b = identity(1), identity(2)
    for t in (a, b):
        run(factory, c.enqueue, t)
    # Simulate lost acknowledgement after a real commit.
    with factory() as s:
        c.begin(s)
        assert c.claim(s, a).acquired
        s.commit()
    with pytest.raises(ConnectionError):
        raise ConnectionError("commit acknowledgement lost")
    assert run(factory, c.claim, b).blocker == a
    assert run(factory, c.claim, a).acquired


def test_status_errors_and_stale_reconciliation(factory):
    a, b = identity(1), identity(2)
    for t in (a, b):
        run(factory, c.enqueue, t)
    run(factory, c.claim, a)

    class RacingProvider:
        async def status(self, owner):
            assert run(factory, c.release, owner)
            assert run(factory, c.claim, b).acquired
            return c.Status.FINISHED

    assert not asyncio.run(c.reconcile_blocker(factory, RacingProvider(), a))
    assert run(factory, c.claim, b).acquired

    class FailingProvider:
        async def status(self, owner):
            raise RuntimeError("status unavailable")

    with pytest.raises(RuntimeError):
        asyncio.run(c.reconcile_blocker(factory, FailingProvider(), b))
    assert run(factory, c.claim, b).acquired


def test_database_failure_does_not_release(factory):
    a, b = identity(1), identity(2)
    for t in (a, b):
        run(factory, c.enqueue, t)
    run(factory, c.claim, a)
    with factory() as session:
        c.begin(session)
        assert c.release(session, a)
        session.rollback()
    assert run(factory, c.claim, b).blocker == a


def test_migration_sqlite(tmp_path):
    from sqlalchemy import inspect

    from wgoctopus_orch.db import upgrade_to_head

    url = f"sqlite:///{tmp_path}/migration.db"
    upgrade_to_head(url)
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        assert "coordinator_resources" in inspector.get_table_names()
        assert "coordinator_tickets" in inspector.get_table_names()
        assert any(
            i["name"] == "uq_coordinator_active" and i["unique"]
            for i in inspector.get_indexes("coordinator_tickets")
        )
    finally:
        engine.dispose()


def test_unique_identifiers(factory):
    from sqlalchemy.exc import IntegrityError

    original = identity(1)
    run(factory, c.enqueue, original)
    for duplicate in (replace(identity(2), operation_id=original.operation_id),
                      replace(identity(3), attempt_id=original.attempt_id)):
        with pytest.raises(IntegrityError):
            run(factory, c.enqueue, duplicate)


def test_concurrent_enqueue(factory):
    tickets = [identity(n) for n in range(8)]
    barrier = Barrier(len(tickets))

    def enqueue(ticket):
        barrier.wait()
        return run(factory, c.enqueue, ticket)

    with ThreadPoolExecutor(len(tickets)) as pool:
        assert sorted(pool.map(enqueue, tickets)) == list(range(1, 9))


def test_concurrent_release_release(factory):
    owner = identity(1)
    run(factory, c.enqueue, owner)
    run(factory, c.claim, owner)
    barrier = Barrier(2)

    def release():
        barrier.wait()
        return run(factory, c.release, owner)

    with ThreadPoolExecutor(2) as pool:
        results = [pool.submit(release) for _ in range(2)]
        assert sorted(f.result() for f in results) == [False, True]


def test_concurrent_release_claim(factory):
    owner, waiter = identity(1), identity(2)
    for ticket in (owner, waiter):
        run(factory, c.enqueue, ticket)
    run(factory, c.claim, owner)
    barrier = Barrier(2)

    def invoke(fn, ticket):
        barrier.wait()
        return run(factory, fn, ticket)

    with ThreadPoolExecutor(2) as pool:
        released = pool.submit(invoke, c.release, owner)
        claimed = pool.submit(invoke, c.claim, waiter)
        assert released.result()
        result = claimed.result()
    assert result.acquired or result.blocker == owner
    assert run(factory, c.claim, waiter).acquired


def test_client_database_error_preserves_owner(factory):
    from sqlalchemy import event
    from sqlalchemy.exc import OperationalError

    owner, waiter = identity(1), identity(2)
    for ticket in (owner, waiter):
        run(factory, c.enqueue, ticket)
    run(factory, c.claim, owner)
    engine = factory.kw['bind']

    def fail_update(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith('UPDATE COORDINATOR_TICKETS'):
            raise OperationalError(statement, parameters, Exception('injected database failure'))

    event.listen(engine, 'before_cursor_execute', fail_update)
    try:
        with pytest.raises(OperationalError):
            run(factory, c.release, owner)
    finally:
        event.remove(engine, 'before_cursor_execute', fail_update)
    assert run(factory, c.claim, waiter).blocker == owner


def test_client_commit_ack_lost(factory, monkeypatch):
    owner, waiter = identity(1), identity(2)
    for ticket in (owner, waiter):
        run(factory, c.enqueue, ticket)
    engine = factory.kw['bind']
    original_commit = engine.dialect.do_commit

    def lost_ack(connection):
        original_commit(connection)
        raise ConnectionError('injected lost commit acknowledgement')

    with monkeypatch.context() as patch:
        patch.setattr(engine.dialect, 'do_commit', lost_ack)
        with pytest.raises(ConnectionError):
            run(factory, c.claim, owner)
    assert run(factory, c.claim, waiter).blocker == owner
    assert run(factory, c.claim, owner).acquired


def test_postgresql_distinct_resources_do_not_block(factory):
    if factory.kw['bind'].dialect.name != 'postgresql':
        pytest.skip('SQLite serializes writers database-wide')
    first, second = identity(101, 'first'), identity(102, 'second')
    for ticket in (first, second):
        run(factory, c.enqueue, ticket)
    locked, release = Event(), Event()

    def hold_first():
        with factory() as session:
            c.begin(session)
            assert c.claim(session, first).acquired
            locked.set()
            assert release.wait(10)
            session.commit()

    with ThreadPoolExecutor(2) as pool:
        held = pool.submit(hold_first)
        try:
            assert locked.wait(10)
            other = pool.submit(run, factory, c.claim, second)
            assert other.result(timeout=5).acquired
        finally:
            release.set()
            held.result(timeout=10)


def test_migration_postgresql(postgres_url):
    from sqlalchemy import inspect
    from wgoctopus_orch.db import upgrade_to_head

    upgrade_to_head(postgres_url)
    engine = create_engine(postgres_url)
    try:
        inspector = inspect(engine)
        assert {'coordinator_resources', 'coordinator_tickets'} <= set(inspector.get_table_names())
        indexes = inspector.get_indexes('coordinator_tickets')
        active = next(index for index in indexes if index['name'] == 'uq_coordinator_active')
        assert active['unique']
        assert 'state' in str(active['dialect_options']['postgresql_where'])
        with engine.connect() as conn:
            assert conn.scalar(text('SELECT version_num FROM alembic_version')) == '0036_resource_coordinator'
    finally:
        engine.dispose()


def test_reconcile_worker_cancellation_waits_for_session_close(factory):
    owner = identity(80)
    run(factory, c.enqueue, owner)
    run(factory, c.claim, owner)
    entered, proceed, closed = Event(), Event(), Event()

    class SessionWrapper:
        def __enter__(self):
            self.session = factory()
            entered.set()
            assert proceed.wait(5)
            return self.session.__enter__()

        def __exit__(self, *args):
            try:
                return self.session.__exit__(*args)
            finally:
                closed.set()

    async def exercise():
        task = asyncio.create_task(c.reconcile_blocker(
            SessionWrapper, FakeProvider(c.Status.FINISHED), owner))
        assert await asyncio.to_thread(entered.wait, 5)
        task.cancel()
        await asyncio.sleep(0.02)
        assert not task.done()
        proceed.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert closed.is_set()

    try:
        asyncio.run(exercise())
    finally:
        proceed.set()
    with factory() as session:
        assert session.get(CoordinatorTicket, owner.ticket_id).state == 'released'


def test_manager_guard_serializes_commit_and_restart(factory):
    resource = uuid4().hex
    owner, waiter = identity(1, resource), identity(2, resource)
    for ticket in (owner, waiter):
        run(factory, c.enqueue, ticket)

    async def exercise():
        guard = c.manager_guard(resource)
        assert await guard.reconcile(FakeManager().safe)
        entered, proceed = asyncio.Event(), asyncio.Event()

        async def first():
            async with guard:
                with factory() as session:
                    c.begin(session)
                    assert guard.claim(session, owner).acquired
                    entered.set()
                    await proceed.wait()
                    session.commit()
                    guard.committed()

        async def second():
            await entered.wait()
            async with c.manager_guard(resource) as other:
                with factory() as session:
                    c.begin(session)
                    result = other.claim(session, waiter)
                    session.commit()
                    other.committed()
                    return result

        one = asyncio.create_task(first())
        two = asyncio.create_task(second())
        await entered.wait()
        await asyncio.sleep(0.01)
        assert not two.done()
        proceed.set()
        await one
        assert (await two).blocker == owner
        # A fresh guard models a restarted process: an active ticket is not a launch permit.
        fresh = c.ManagerGuard(resource)
        assert await fresh.reconcile(FakeManager().safe)
        with pytest.raises(c.AlreadyActive):
            async with fresh:
                with factory() as session:
                    c.begin(session)
                    fresh.claim(session, owner)

    asyncio.run(exercise())


def test_manager_guard_lost_ack_and_cancellation_fail_closed(factory):
    async def exercise(cancel):
        resource = uuid4().hex
        owner = identity(resource, resource)
        run(factory, c.enqueue, owner)
        guard = c.manager_guard(resource)
        assert await guard.reconcile(FakeManager().safe)
        entered = asyncio.Event()

        async def operation():
            async with guard:
                with factory() as session:
                    c.begin(session)
                    assert guard.claim(session, owner).acquired
                    if cancel:
                        entered.set()
                        await asyncio.Event().wait()
                    session.commit()
                    raise ConnectionError('lost ACK')

        task = asyncio.create_task(operation())
        if cancel:
            await entered.wait()
            task.cancel()
        with pytest.raises(asyncio.CancelledError if cancel else ConnectionError):
            await task
        with pytest.raises(c.IndeterminateResource):
            async with c.manager_guard(resource):
                pass

    asyncio.run(exercise(False))
    asyncio.run(exercise(True))


def test_guard_release_commit_ack_loss_blocks_concurrent_claim(factory, monkeypatch):
    owner, waiter = identity(1, uuid4().hex), None
    waiter = identity(2, owner.resource_id)
    for ticket in (owner, waiter):
        run(factory, c.enqueue, ticket)
    run(factory, c.claim, owner)
    engine = factory.kw['bind']
    original_commit = engine.dialect.do_commit

    async def exercise():
        guard = c.manager_guard(owner.resource_id)
        assert await guard.reconcile(FakeManager().safe)
        release_entered, proceed = asyncio.Event(), asyncio.Event()

        async def release_owner():
            async with guard:
                with factory() as session:
                    c.begin(session)
                    assert guard.release(session, owner)
                    release_entered.set()
                    await proceed.wait()
                    def lost_ack(connection):
                        original_commit(connection)
                        raise ConnectionError('physical release commit ACK lost')
                    with monkeypatch.context() as patch:
                        patch.setattr(engine.dialect, 'do_commit', lost_ack)
                        session.commit()
                    guard.committed()

        async def claim_waiter():
            await release_entered.wait()
            async with guard:
                with factory() as session:
                    c.begin(session)
                    result = guard.claim(session, waiter)
                    session.commit()
                    guard.committed()
                    return result

        releasing = asyncio.create_task(release_owner())
        claiming = asyncio.create_task(claim_waiter())
        await release_entered.wait()
        await asyncio.sleep(0)
        assert not claiming.done()
        proceed.set()
        with pytest.raises(ConnectionError, match='physical release'):
            await releasing
        with pytest.raises(c.IndeterminateResource):
            await claiming

    asyncio.run(exercise())
    with factory() as session:
        assert session.get(CoordinatorTicket, owner.ticket_id).state == 'released'
        assert session.get(CoordinatorTicket, waiter.ticket_id).state == 'waiting'

    async def restart():
        guard = c.ManagerGuard(owner.resource_id)
        manager = FakeManager(False)
        assert not await guard.reconcile(manager.safe)
        with pytest.raises(c.IndeterminateResource):
            async with guard:
                pass
        manager.value = True
        assert await guard.reconcile(manager.safe)
        async with guard:
            with factory() as session:
                c.begin(session)
                assert guard.claim(session, waiter).acquired
                session.commit()
                guard.committed()

    asyncio.run(restart())


def test_restart_barrier_requires_manager_confirmation(factory):
    resource = uuid4().hex
    owner, waiter = identity(1, resource), identity(2, resource)
    for ticket in (owner, waiter):
        run(factory, c.enqueue, ticket)
    assert run(factory, c.claim, owner).acquired
    assert run(factory, c.release, owner)

    async def exercise():
        guard = c.ManagerGuard(resource)
        manager = FakeManager(False)
        with pytest.raises(c.IndeterminateResource):
            async with guard:
                pass
        assert not await guard.reconcile(manager.safe)
        manager.value = None
        assert not await guard.reconcile(manager.safe)
        manager.value = RuntimeError('provider failed')
        with pytest.raises(RuntimeError, match='provider failed'):
            await guard.reconcile(manager.safe)
        with pytest.raises(c.IndeterminateResource):
            async with guard:
                pass
        manager.value = True
        assert await guard.reconcile(manager.safe)
        async with guard:
            with factory() as session:
                c.begin(session)
                assert guard.claim(session, waiter).acquired
                session.commit()
                guard.committed()
        assert manager.calls == [resource] * 4

    asyncio.run(exercise())


def test_reconcile_serializes_and_cancellation_fails_closed():
    async def exercise():
        guard = c.ManagerGuard('resource')
        entered, proceed = asyncio.Event(), asyncio.Event()

        async def check(resource):
            entered.set()
            await proceed.wait()
            return True

        task = asyncio.create_task(guard.reconcile(check))
        await entered.wait()

        async def admit():
            async with guard:
                return True

        waiter = asyncio.create_task(admit())
        await asyncio.sleep(0)
        assert not waiter.done()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with pytest.raises(c.IndeterminateResource):
            await waiter
        assert await guard.reconcile(FakeManager().safe)
        assert await admit()

    asyncio.run(exercise())


def test_run_transaction_sqlite_lock_heartbeat_and_repeated_cancel(tmp_path):
    engine = create_engine(f'sqlite:///{tmp_path}/lock.db', connect_args={'timeout': 5})
    CoordinatorResource.__table__.create(engine)
    CoordinatorTicket.__table__.create(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    ticket = identity(1, uuid4().hex)
    guard = c.ManagerGuard(ticket.resource_id)
    entered = Event()

    class FakeTransactionManager:
        def enqueue(self, session):
            entered.set()
            return c.enqueue(session, ticket)

    async def exercise():
        assert await guard.reconcile(FakeManager().safe)
        with engine.connect() as blocker:
            blocker.exec_driver_sql('BEGIN IMMEDIATE')
            task = asyncio.create_task(guard.run_transaction(
                factory, ticket.resource_id, FakeTransactionManager().enqueue))
            # The callback cannot start until the real SQLite write lock is released.
            for _ in range(5):
                await asyncio.sleep(0.02)
            assert not entered.is_set() and not task.done()
            task.cancel()
            await asyncio.sleep(0.02)
            task.cancel()
            await asyncio.sleep(0.02)
            assert not task.done()
            waiter = asyncio.create_task(guard.run_transaction(
                factory, ticket.resource_id, lambda session: None))
            await asyncio.sleep(0.02)
            assert not waiter.done()
            blocker.rollback()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert await waiter is None
        assert entered.is_set()
        with factory() as session:
            assert session.get(CoordinatorTicket, ticket.ticket_id) is not None

    try:
        asyncio.run(exercise())
    finally:
        engine.dispose()


def test_run_transaction_commit_ack_and_callback_failure(tmp_path, monkeypatch):
    engine = create_engine(f'sqlite:///{tmp_path}/ack.db')
    CoordinatorResource.__table__.create(engine)
    CoordinatorTicket.__table__.create(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    ticket = identity(1, uuid4().hex)
    guard = c.ManagerGuard(ticket.resource_id)
    original_commit = engine.dialect.do_commit

    def lost_ack(connection):
        original_commit(connection)
        raise ConnectionError('lost ACK')

    async def exercise():
        assert await guard.reconcile(FakeManager().safe)
        with monkeypatch.context() as patch:
            patch.setattr(engine.dialect, 'do_commit', lost_ack)
            with pytest.raises(ConnectionError, match='lost ACK'):
                await guard.run_transaction(factory, ticket.resource_id,
                                            lambda session: c.enqueue(session, ticket))
        with pytest.raises(c.IndeterminateResource):
            await guard.run_transaction(factory, ticket.resource_id, lambda session: None)
        assert await guard.reconcile(FakeManager().safe)

        def fail(session):
            c.cancel_waiting(session, ticket)
            raise ValueError('callback failure')

        with pytest.raises(ValueError, match='callback failure'):
            await guard.run_transaction(factory, ticket.resource_id, fail)
        with pytest.raises(c.IndeterminateResource):
            await guard.run_transaction(factory, ticket.resource_id, lambda session: None)
        with factory() as session:
            assert session.get(CoordinatorTicket, ticket.ticket_id).state == 'waiting'
        assert await guard.reconcile(FakeManager().safe)
        assert await guard.run_transaction(factory, ticket.resource_id,
                                           lambda session: c.cancel_waiting(session, ticket))
        with pytest.raises(ValueError):
            await guard.run_transaction(factory, 'wrong-resource', lambda session: None)

    try:
        asyncio.run(exercise())
    finally:
        engine.dispose()


def test_manager_guard_sequential_loops_same_resource_fifo():
    resource = 'sequential-loop-resource'

    async def exercise():
        guard = c.manager_guard(resource)
        assert c.manager_guard(resource) is guard
        with pytest.raises(c.IndeterminateResource):
            async with guard:
                pass
        assert await guard.reconcile(FakeManager().safe)
        entered = []
        async with guard:
            async def waiter(number):
                async with c.manager_guard(resource):
                    entered.append(number)
                    await asyncio.sleep(0)

            tasks = []
            for number in range(4):
                tasks.append(asyncio.create_task(waiter(number)))
                await asyncio.sleep(0)
            assert entered == []
        await asyncio.gather(*tasks)
        assert entered == list(range(4))

    asyncio.run(exercise())
    asyncio.run(exercise())
