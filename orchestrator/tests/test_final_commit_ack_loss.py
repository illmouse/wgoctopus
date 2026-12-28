import asyncio

import pytest
from sqlalchemy import event, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Event, Node, ProvisionJob
from wgoctopus_orch.provision import ProvisionError, ProvisionFinalizationUncertain, ProvisionRunner, Step


@pytest.mark.parametrize('checked', [False, True])
def test_committed_finalization_ack_loss_survives_cleanup_cancellation(session, crypto, monkeypatch, checked):
    engine = session.get_bind()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='ack-loss', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id

    class Executor:
        async def close(self):
            pass

    async def step(ctx):
        ctx.extra.update(pull_public_key='pull-key', agent_image_id='image', agent_version='v1')

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: Executor(),
                             steps=[Step('remote', step)])
    job_id = runner.create_job(node_id, {'agent_update': True})
    seen_final = False
    original_commit = engine.dialect.do_commit
    commits_lost = []

    def observe(conn, cursor, statement, parameters, context, executemany):
        nonlocal seen_final
        if statement.lstrip().upper().startswith('INSERT INTO EVENT') and 'provision.succeeded' in str(parameters):
            seen_final = True

    def lose_ack(dbapi_connection):
        original_commit(dbapi_connection)
        if seen_final and not commits_lost:
            commits_lost.append(True)
            task = asyncio.current_task()
            loop = asyncio.get_running_loop()
            loop.call_soon(task.cancel)
            loop.call_soon(task.cancel)
            raise OperationalError('secret-sql', {}, Exception('secret-db'))

    event.listen(engine, 'before_cursor_execute', observe)
    monkeypatch.setattr(engine.dialect, 'do_commit', lose_ack)
    try:
        run = runner.run_job_checked if checked else runner.run_job
        with pytest.raises(ProvisionError, match='commit outcome may be unknown; reconcile before retry') as error:
            asyncio.run(run(job_id))
        assert isinstance(error.value, ProvisionFinalizationUncertain)
        assert 'secret' not in str(error.value)
    finally:
        event.remove(engine, 'before_cursor_execute', observe)
        monkeypatch.setattr(engine.dialect, 'do_commit', original_commit)

    assert commits_lost == [True]
    with factory() as s:
        node = s.get(Node, node_id)
        assert s.get(ProvisionJob, job_id).state == 'succeeded'
        assert (node.pull_public_key, node.agent_image_id, node.agent_version) == ('pull-key', 'image', 'v1')
        events = s.scalars(select(Event).where(Event.subject == 'ack-loss').order_by(Event.id)).all()
        assert [(e.kind, e.data) for e in events] == [
            ('provision.started', {'job_id': job_id}),
            ('agent.updated', {'version': 'v1', 'image_id': 'image'}),
            ('provision.succeeded', {'job_id': job_id}),
        ]
