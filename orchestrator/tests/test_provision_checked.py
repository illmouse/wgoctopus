import asyncio

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Event, Node, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ProvisionError, ProvisionFinalizationUncertain, ProvisionRunner, Step


@pytest.mark.parametrize('outcome', ['success', 'step_error', 'setup_error', 'cancelled'])
def test_checked_job_outcomes(session, crypto, outcome):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='checked', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('agent-token'))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    def connect(*_):
        if outcome == 'setup_error':
            raise ProvisionError('setup agent-token')
        return Executor()

    async def step(ctx):
        if outcome == 'step_error':
            raise ValueError('step agent-token')
        if outcome == 'cancelled':
            raise asyncio.CancelledError

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=connect,
                             steps=[Step('test', step)])
    job_id = runner.create_job(node_id)
    if outcome == 'success':
        assert asyncio.run(runner.run_job_checked(job_id)) is None
    elif outcome == 'cancelled':
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(runner.run_job_checked(job_id))
    else:
        with pytest.raises(ProvisionError) as error:
            asyncio.run(runner.run_job_checked(job_id))
        assert str(error.value) == ('step ***' if outcome == 'step_error' else 'setup ***')
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        assert job.state == {'success': 'succeeded', 'step_error': 'failed',
                             'setup_error': 'failed', 'cancelled': 'cancelled'}[outcome]
        events = s.scalars(select(Event).where(Event.subject == 'checked')).all()
        assert [event.kind for event in events] == [
            'provision.started', 'provision.succeeded' if outcome == 'success' else 'provision.failed']
        if outcome == 'step_error':
            row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id))
            assert row.log == job.error == 'step ***'


def test_checked_job_rejects_missing_and_unclaimable_job(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    runner = ProvisionRunner(factory, crypto, crypto, steps=[])
    with pytest.raises(ProvisionError, match='not found'):
        asyncio.run(runner.run_job_checked(999999))
    with factory.begin() as s:
        node = Node(name='unclaimable', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('agent-token'))
        s.add(node)
        s.flush()
        job = ProvisionJob(node_id=node.id, state='succeeded', options={})
        s.add(job)
        s.flush()
        job_id = job.id
    with pytest.raises(ProvisionError, match='could not be claimed'):
        asyncio.run(runner.run_job_checked(job_id))
    assert asyncio.run(runner.run_job(job_id)) is None


@pytest.mark.parametrize('outcome', ['success', 'failure', 'cancel'])
@pytest.mark.parametrize('checked', [True, False])
def test_close_failure_preserves_outcome(session, crypto, caplog, outcome, checked):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='close-test', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('agent-token'))
        s.add(node)
        s.flush()
        node_id = node.id
    closed = []

    class Executor:
        async def close(self):
            closed.append(True)
            raise RuntimeError('secret-close-token')

    async def step(ctx):
        if outcome == 'failure':
            raise ValueError('original failure')
        if outcome == 'cancel':
            raise asyncio.CancelledError()

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step('test', step)])
    job_id = runner.create_job(node_id)
    run = runner.run_job_checked if checked else runner.run_job
    if outcome == 'cancel':
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(run(job_id))
    elif outcome == 'failure' and checked:
        with pytest.raises(ProvisionError, match='original failure'):
            asyncio.run(run(job_id))
    else:
        assert asyncio.run(run(job_id)) is None
    assert closed == [True]
    assert 'secret-close-token' not in caplog.text
    assert 'executor close failed' in caplog.text
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        assert job.state == {'success': 'succeeded', 'failure': 'failed', 'cancel': 'cancelled'}[outcome]
        if outcome == 'failure':
            assert job.error == 'original failure'


def test_setup_error_never_exposes_credentials(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    secrets = ['password-secret', 'private-key-secret', 'agent-token-secret']
    with factory.begin() as s:
        node = Node(name='setup-secret', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    ssh_password_enc=crypto.encrypt(secrets[0]),
                    ssh_private_key_enc=crypto.encrypt(secrets[1]),
                    agent_token_enc=crypto.encrypt(secrets[2]))
        s.add(node)
        s.flush()
        node_id = node.id

    def connect(*_):
        raise ProvisionError('x' * 495 + ' '.join(secrets))

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=connect, steps=[])
    job_id = runner.create_job(node_id)
    with pytest.raises(ProvisionError) as exc:
        asyncio.run(runner.run_job_checked(job_id))
    with factory() as s:
        assert s.get(ProvisionJob, job_id).error == str(exc.value)
        assert all(secret not in str(exc.value) for secret in secrets)


def test_concurrent_claim_and_legacy_background(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='concurrent', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('agent-token'))
        s.add(node)
        s.flush()
        node_id = node.id
    started = asyncio.Event()
    release = asyncio.Event()
    calls = []

    class Executor:
        async def close(self):
            calls.append('close')

    async def step(ctx):
        calls.append('step')
        started.set()
        await release.wait()

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step('test', step)])
    job_id = runner.create_job(node_id)

    async def run():
        task = runner.run_in_background(job_id)
        await started.wait()
        with pytest.raises(ProvisionError, match='could not be claimed'):
            await runner.run_job_checked(job_id)
        release.set()
        assert await task is None

    asyncio.run(run())
    assert calls == ['step', 'close']
    with factory() as s:
        assert s.get(ProvisionJob, job_id).state == 'succeeded'


@pytest.mark.parametrize('checked', [True, False])
def test_cancel_during_failure_close_waits_for_repeated_cancellation(session, crypto, checked):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='cancel-close', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('agent-token'))
        s.add(node)
        s.flush()
        node_id = node.id

    async def run():
        started, release = asyncio.Event(), asyncio.Event()
        closed = []

        class Executor:
            async def close(self):
                started.set()
                await release.wait()
                closed.append(True)

        async def step(ctx):
            raise ValueError('original agent-token failure')

        runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                                 steps=[Step('test', step)])
        job_id = runner.create_job(node_id)
        task = asyncio.create_task((runner.run_job_checked if checked else runner.run_job)(job_id))
        await asyncio.wait_for(started.wait(), 2)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
        assert closed == [True]
        with factory() as s:
            job = s.get(ProvisionJob, job_id)
            row = s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id))
            assert job.state == row.state == 'failed'
            assert job.error == row.log == 'original *** failure'

    asyncio.run(run())


def test_checked_started_event_failure_rolls_back_claim(session, crypto):
    from sqlalchemy import event
    from sqlalchemy.exc import OperationalError

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='claim-atomic', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id
    runner = ProvisionRunner(factory, crypto, crypto, steps=[])
    job_id = runner.create_job(node_id)

    def fail_insert(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith('INSERT INTO EVENTS'):
            raise OperationalError(statement, parameters, Exception('secret-db'))

    engine = session.get_bind()
    event.listen(engine, 'before_cursor_execute', fail_insert)
    try:
        with pytest.raises(ProvisionError, match='^provisioning database error$') as error:
            asyncio.run(runner.run_job_checked(job_id))
        assert not isinstance(error.value, ProvisionFinalizationUncertain)
        assert error.value.__suppress_context__
    finally:
        event.remove(engine, 'before_cursor_execute', fail_insert)
    with factory() as s:
        assert s.get(ProvisionJob, job_id).state == 'queued'
        assert s.scalars(select(Event).where(Event.subject == 'claim-atomic')).all() == []


@pytest.mark.parametrize('fault', ['none', 'agent.updated', 'provision.succeeded', 'commit'])
def test_checked_finalization_atomic(session, crypto, fault):
    from sqlalchemy import event
    from sqlalchemy.exc import OperationalError

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='event-failure', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    calls = []
    async def step(ctx):
        calls.append('remote')
        ctx.extra.update(pull_public_key='pull-key', agent_image_id='image', agent_version='v1')

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step('remote', step)])
    job_id = runner.create_job(node_id, {'agent_update': True})
    engine = session.get_bind()
    seen_final = []
    def inject(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith('INSERT INTO EVENT'):
            if 'agent.updated' in str(parameters):
                seen_final.append(True)
            if fault in ('agent.updated', 'provision.succeeded') and fault in str(parameters):
                raise OperationalError('secret-sql', {}, Exception('secret-db'))
    def fail_commit(conn):
        if fault == 'commit' and seen_final:
            raise OperationalError('secret-sql', {}, Exception('secret-db'))
    event.listen(engine, 'before_cursor_execute', inject)
    event.listen(engine, 'commit', fail_commit)
    try:
        if fault == 'none':
            assert asyncio.run(runner.run_job_checked(job_id)) is None
        else:
            with pytest.raises(ProvisionFinalizationUncertain, match='commit outcome may be unknown; reconcile before retry'):
                asyncio.run(runner.run_job_checked(job_id))
    finally:
        event.remove(engine, 'before_cursor_execute', inject)
        event.remove(engine, 'commit', fail_commit)
    assert calls == ['remote']
    with factory() as s:
        node = s.get(Node, node_id)
        job = s.get(ProvisionJob, job_id)
        events = s.scalars(select(Event).where(Event.subject == 'event-failure').order_by(Event.id)).all()
        if fault == 'none':
            assert job.state == 'succeeded'
            assert (node.pull_public_key, node.agent_image_id, node.agent_version) == ('pull-key', 'image', 'v1')
            assert [(e.kind, e.data) for e in events] == [
                ('provision.started', {'job_id': job_id}),
                ('agent.updated', {'version': 'v1', 'image_id': 'image'}),
                ('provision.succeeded', {'job_id': job_id})]
        else:
            assert job.state == 'running'
            assert (node.pull_public_key, node.agent_image_id, node.agent_version) == (None, None, None)
            assert [e.kind for e in events] == ['provision.started']


def test_checked_cancellation_survives_database_failure(session, crypto, monkeypatch):
    from sqlalchemy.exc import OperationalError

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='cancel-db', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    async def cancel(ctx):
        def fail(*args, **kwargs):
            raise OperationalError('secret-sql', {}, Exception('secret-db'))
        monkeypatch.setattr(factory, 'begin', fail)
        raise asyncio.CancelledError

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step('cancel', cancel)])
    job_id = runner.create_job(node_id)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(runner.run_job_checked(job_id))
    with factory() as s:
        assert s.get(ProvisionJob, job_id).state == 'running'


@pytest.mark.parametrize('checked', [True, False])
def test_cancel_during_success_close_waits_for_repeated_cancellation(session, crypto, checked):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='cancel-success-close', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id

    async def run():
        started, release = asyncio.Event(), asyncio.Event()
        calls = []

        class Executor:
            async def close(self):
                calls.append('started')
                started.set()
                await release.wait()
                calls.append('finished')

        async def step(ctx):
            pass

        runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                                 steps=[Step('test', step)])
        job_id = runner.create_job(node_id)
        task = asyncio.create_task((runner.run_job_checked if checked else runner.run_job)(job_id))
        await asyncio.wait_for(started.wait(), 2)
        for _ in range(2):
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
        assert calls == ['started', 'finished']
        with factory() as s:
            assert s.get(ProvisionJob, job_id).state == 'cancelled'
            assert s.scalar(select(ProvisionStep).where(ProvisionStep.job_id == job_id)).state == 'ok'

    asyncio.run(run())


@pytest.mark.parametrize('where', ['claim', 'agent.updated'])
def test_background_database_failure_is_retrieved_and_sanitized(session, crypto, monkeypatch, caplog, where):
    from sqlalchemy.exc import OperationalError

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='background-db', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(), steps=[])
    job_id = runner.create_job(node_id, {'agent_update': True})
    def fail(*args, **kwargs):
        raise OperationalError('secret-sql', {}, Exception('secret-db'))
    if where == 'claim':
        monkeypatch.setattr(factory, 'begin', fail)
    else:
        from sqlalchemy import event
        engine = session.get_bind()
        def fail_agent(conn, cursor, statement, parameters, context, executemany):
            if statement.lstrip().upper().startswith('INSERT INTO EVENT') and 'agent.updated' in str(parameters):
                fail()
        event.listen(engine, 'before_cursor_execute', fail_agent)

    async def run():
        loop = asyncio.get_running_loop()
        errors = []
        loop.set_exception_handler(lambda loop, context: errors.append(context))
        task = runner.run_in_background(job_id)
        while not task.done():
            await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert job_id not in runner.active_jobs()
        del task
        import gc
        gc.collect()
        await asyncio.sleep(0)
        assert errors == []

    try:
        asyncio.run(run())
    finally:
        if where == 'agent.updated':
            event.remove(engine, 'before_cursor_execute', fail_agent)
    assert 'background provisioning failed' in caplog.text
    assert 'secret-sql' not in caplog.text and 'secret-db' not in caplog.text
    with factory() as s:
        assert s.get(ProvisionJob, job_id).state == ('queued' if where == 'claim' else 'running')


def test_unknown_setup_error_does_not_expose_exception(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name="unknown-setup", ssh_host="host", ssh_user="root", mgmt_mode="push",
                    agent_token_enc=crypto.encrypt("agent-token"))
        s.add(node)
        s.flush()
        node_id = node.id

    def connect(*_):
        raise RuntimeError("unknown-sensitive-data")

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=connect, steps=[])
    job_id = runner.create_job(node_id)
    with pytest.raises(ProvisionError) as exc:
        asyncio.run(runner.run_job_checked(job_id))
    assert str(exc.value) == "provisioning setup failed (connection)"
    with factory() as s:
        assert s.get(ProvisionJob, job_id).error == str(exc.value)


def test_unapproved_ssh_identity_reports_action(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='unapproved-identity', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('agent-token'),
                    ssh_password_enc=crypto.encrypt('ssh-password'))
        s.add(node)
        s.flush()
        node_id = node.id

    from types import SimpleNamespace
    settings = SimpleNamespace(ssh_key_file=None)
    runner = ProvisionRunner(factory, crypto, settings, steps=[])
    job_id = runner.create_job(node_id)
    with pytest.raises(ProvisionError) as exc:
        asyncio.run(runner.run_job_checked(job_id))
    assert str(exc.value) == 'SSH host identity approval is required. Probe and approve the host key.'
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        assert job.state == 'failed'
        assert job.error == str(exc.value)
