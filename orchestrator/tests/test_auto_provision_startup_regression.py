import asyncio

import pytest
from sqlalchemy import select

from wgoctopus_orch import api
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, Node, ProvisionJob
from wgoctopus_orch.provision import ProvisionRunner


@pytest.mark.asyncio
@pytest.mark.parametrize('state', ['queued', 'running'])
async def test_startup_does_not_retry_interrupted_auto_job(tmp_path, crypto, monkeypatch, state):
    engine = make_engine(f"sqlite:///{tmp_path / 'startup.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    with sessions.begin() as s:
        interrupted = Node(name='interrupted', ssh_host='host', ssh_user='root', mgmt_mode='push',
                           agent_token_enc=crypto.encrypt('token'), provision_options={'auto': True})
        new = Node(name='new', ssh_host='new-host', ssh_user='root', mgmt_mode='push',
                   agent_token_enc=crypto.encrypt('token'), provision_options={'auto': True})
        s.add_all([interrupted, new])
        s.flush()
        interrupted_id, new_id = interrupted.id, new.id
        job = ProvisionJob(node_id=interrupted_id, state=state, options={})
        s.add(job)
        s.flush()
        job_id = job.id

    started = []
    monkeypatch.setattr(ProvisionRunner, 'run_in_background',
                        lambda self, job_id, *, automatic_node_id=None: started.append((job_id, automatic_node_id)))
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'true')

    class Reconciler:
        def __init__(self):
            self._kick = asyncio.Event()

        async def run(self, stop):
            await stop.wait()

    monkeypatch.setattr(api, 'build_reconciler', lambda *args, **kwargs: Reconciler())
    monkeypatch.setattr(api, 'build_failover', lambda *args, **kwargs: None)
    app = api.create_app(session_factory=sessions, crypto=crypto, migrate=False)
    try:
        async with app.router.lifespan_context(app):
            with sessions() as s:
                jobs = list(s.scalars(select(ProvisionJob).order_by(ProvisionJob.id)))
                assert len(jobs) == 2
                assert (jobs[0].id, jobs[0].node_id, jobs[0].state, jobs[0].error) == (
                    job_id, interrupted_id, 'failed', 'interrupted by restart')
                assert jobs[0].finished_at is not None
                assert (jobs[1].node_id, jobs[1].state) == (new_id, 'queued')
                assert started == [(jobs[1].id, new_id)]
            retry = app.state.provision.create_job(interrupted_id, {})
            assert retry != job_id
    finally:
        engine.dispose()
