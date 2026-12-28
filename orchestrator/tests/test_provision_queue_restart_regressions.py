import asyncio
import sqlite3

import pytest
from sqlalchemy import event, select
from sqlalchemy.exc import OperationalError

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, Node, Operation, ProvisionJob
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch.operation_queue import OperationQueue
from wgoctopus_orch.provision import ProvisionFinalizationUncertain, ProvisionRunner, Step


def test_restart_recovers_queued_job_and_allows_manual_retry(tmp_path, crypto):
    engine = make_engine(f"sqlite:///{tmp_path / 'restart.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    with sessions.begin() as s:
        node = Node(name='restart', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id

    async def scenario():
        resource = f'node:{node_id}'
        old = OperationManager(sessions)
        await old.recover_resource(resource)
        entered, release = asyncio.Event(), asyncio.Event()

        async def blocker(ctx):
            entered.set()
            await release.wait()

        first = asyncio.create_task(OperationQueue(old).run(resource, blocker))
        await asyncio.wait_for(entered.wait(), 3)
        runner = ProvisionRunner(sessions, crypto, crypto, operation_manager=old)
        job_id = runner.create_job(node_id, {})
        task = runner.run_in_background(job_id)
        while len(old._registered) < 2:
            await asyncio.sleep(.001)
        with sessions() as s:
            assert s.get(ProvisionJob, job_id).state == 'queued'
        # Snapshot the database while the queue is blocked, as after process loss.
        snapshot = tmp_path / 'snapshot.db'
        with sqlite3.connect(tmp_path / 'restart.db') as source, sqlite3.connect(snapshot) as dest:
            source.backup(dest)
        task.cancel()
        release.set()
        await asyncio.gather(task, first, return_exceptions=True)
        await old.shutdown()

        restarted_engine = make_engine(f'sqlite:///{snapshot}')
        restarted_sessions = make_session_factory(restarted_engine)
        manager = OperationManager(restarted_sessions)
        await manager.recover_pending()
        class Executor:
            async def close(self):
                pass

        async def step(ctx):
            pass

        restarted = ProvisionRunner(restarted_sessions, crypto, crypto, operation_manager=manager,
                                    executor_factory=lambda *_: Executor(), steps=[Step('remote', step)])
        restarted.recover_interrupted()
        with restarted_sessions() as s:
            job = s.get(ProvisionJob, job_id)
            assert (job.state, job.error) == ('failed', 'interrupted by restart')
            assert job.finished_at is not None
        retry = restarted.create_job(node_id, {})
        assert retry != job_id
        with restarted_sessions() as s:
            assert s.get(ProvisionJob, retry).state == 'queued'
            assert 'cancelled' in s.scalars(select(Operation.state)).all()
        assert (await restarted.run_in_background(retry)).state == 'succeeded'
        with restarted_sessions() as s:
            assert s.get(ProvisionJob, retry).state == 'succeeded'
        await manager.shutdown()
        restarted_engine.dispose()

    try:
        asyncio.run(asyncio.wait_for(scenario(), 10))
    finally:
        engine.dispose()


def test_queue_preserves_finalization_uncertainty(tmp_path, crypto, monkeypatch, caplog):
    engine = make_engine(f"sqlite:///{tmp_path / 'uncertain.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    with sessions.begin() as s:
        node = Node(name='uncertain', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    async def step(ctx):
        pass

    seen_final = False
    lost = []
    original_commit = engine.dialect.do_commit

    def observe(conn, cursor, statement, parameters, context, executemany):
        nonlocal seen_final
        if statement.lstrip().upper().startswith('INSERT INTO EVENT') and 'provision.succeeded' in str(parameters):
            seen_final = True

    def lose_ack(connection):
        original_commit(connection)
        if seen_final and not lost:
            lost.append(True)
            raise OperationalError('secret-sql', {}, Exception('secret-db'))

    async def scenario():
        manager = OperationManager(sessions)
        await manager.recover_resource(f'node:{node_id}')
        runner = ProvisionRunner(sessions, crypto, crypto, executor_factory=lambda *_: Executor(),
                                 steps=[Step('remote', step)], operation_manager=manager)
        job_id = runner.create_job(node_id, {})
        event.listen(engine, 'before_cursor_execute', observe)
        monkeypatch.setattr(engine.dialect, 'do_commit', lose_ack)
        try:
            task = runner.run_in_background(job_id)
            with pytest.raises(ProvisionFinalizationUncertain, match='reconcile before retry'):
                await task
            await asyncio.sleep(0)
        finally:
            event.remove(engine, 'before_cursor_execute', observe)
            monkeypatch.setattr(engine.dialect, 'do_commit', original_commit)
        assert lost == [True]
        assert 'reconcile before retry' in caplog.text
        assert 'secret' not in caplog.text
        with sessions() as s:
            assert s.get(ProvisionJob, job_id).state == 'succeeded'
            assert s.scalar(select(Operation.state)) == 'failed'
        await manager.shutdown()

    try:
        asyncio.run(asyncio.wait_for(scenario(), 10))
    finally:
        engine.dispose()
