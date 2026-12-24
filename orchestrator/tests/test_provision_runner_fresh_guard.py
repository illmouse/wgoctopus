import asyncio
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from threading import Event as ThreadEvent

import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Event, Node, ProvisionHandoff, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ProvisionError, ProvisionRunner, Step


@pytest.fixture
def guarded_runner(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name="guard-runner", ssh_host="host", ssh_user="root",
                    mgmt_mode="push", agent_token_enc=crypto.encrypt("token"))
        s.add(node)
        s.flush()
        node_id = node.id
        parent = ProvisionJob(node_id=node_id, state="failed", options={})
        s.add(parent)
        s.flush()
        parent_id = parent.id

    def connect(*args):
        pytest.fail("guarded job opened a remote connection")

    async def step(ctx):
        pytest.fail("guarded job executed a step")

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=connect,
                             steps=[Step("guarded", step)])
    return factory, runner, node_id, parent_id


def add_handoff(factory, node_id, parent_id, status):
    with factory.begin() as s:
        s.add(ProvisionHandoff(node_id=node_id, origin_job_id=parent_id,
                               bootstrap_user="root", status=status))


def test_create_job_guards_pending_handoff_and_allows_retry(guarded_runner):
    factory, runner, node_id, parent_id = guarded_runner
    add_handoff(factory, node_id, parent_id, "pending")
    with pytest.raises(ProvisionError, match="unfinished handoff"):
        runner.create_job(node_id)
    with factory() as s:
        assert s.query(ProvisionJob).filter_by(node_id=node_id).count() == 1
        assert s.query(ProvisionStep).count() == 0
    with pytest.raises(ProvisionError, match='inputs changed or are unavailable'):
        runner.create_job(node_id, retry_of_job_id=parent_id)


def test_create_job_serializes_with_handoff_writer(guarded_runner):
    factory, runner, node_id, parent_id = guarded_runner
    entered = ThreadEvent()

    def create():
        entered.set()
        return runner.create_job(node_id)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with factory.begin() as s:
            s.connection().exec_driver_sql("BEGIN IMMEDIATE")
            s.add(ProvisionHandoff(node_id=node_id, origin_job_id=parent_id,
                                   bootstrap_user="root", status="pending"))
            s.flush()
            future = pool.submit(create)
            assert entered.wait(5)
            with pytest.raises(TimeoutError):
                future.result(timeout=0.2)
        with pytest.raises(ProvisionError, match="unfinished handoff"):
            future.result(timeout=5)
    with factory() as s:
        assert s.query(ProvisionJob).filter_by(node_id=node_id).count() == 1


@pytest.mark.parametrize("run_kind", ["fresh", None])
def test_queued_fresh_job_rechecks_pending_handoff(guarded_runner, run_kind):
    factory, runner, node_id, parent_id = guarded_runner
    job_id = runner.create_job(node_id)
    with factory.begin() as s:
        s.get(ProvisionJob, job_id).run_kind = run_kind
    add_handoff(factory, node_id, parent_id, "pending")
    asyncio.run(runner.run_job(job_id))
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        assert job.state == "failed"
        assert "unfinished handoff" in job.error
        assert job.started_at is None and job.finished_at is not None
        assert job.checkpoint_context is None
        assert s.query(ProvisionStep).filter_by(job_id=job_id).one().state == "pending"
        assert s.query(Event).filter_by(kind="provision.failed").count() == 1


@pytest.mark.parametrize("status", ["completed", "manual_action", "deferred", "protected"])
def test_non_pending_handoffs_allow_fresh_job(guarded_runner, status):
    factory, runner, node_id, parent_id = guarded_runner
    add_handoff(factory, node_id, parent_id, status)
    job_id = runner.create_job(node_id)
    with factory() as s:
        assert s.get(ProvisionJob, job_id).state == "queued"
