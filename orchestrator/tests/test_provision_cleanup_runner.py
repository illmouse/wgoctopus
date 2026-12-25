import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier, Event
from uuid import uuid4

import asyncssh
import pytest
from sqlalchemy import event, text
from sqlalchemy.orm import Session, sessionmaker
from test_provision_user_install import first_install  # noqa: F401

from wgoctopus_orch.models import (
    Node,
    ProvisionCandidate,
    ProvisionCleanupIntent,
    ProvisionHandoff,
    ProvisionJob,
    ProvisionStep,
)
from wgoctopus_orch.provision import ExecResult, ProvisionError, ProvisionRunner, Step
from wgoctopus_orch.provision_cleanup_remote import PreimageRead
from wgoctopus_orch.provision_steps import harden, mgmt_user


class FakeSSH:
    bootstrap_user = 'root'
    bootstrap_auth_policy = 'keyonly'
    bootstrap_auth_method = 'publickey'
    use_sudo = False
    conn = object()

    def __init__(self):
        self.key = asyncssh.generate_private_key('ssh-ed25519')
        self.bootstrap_public_key = self.key.export_public_key().decode().strip()
        self.commands = []
        self.account = False
        self.verifications = 0
        self.image = (self.bootstrap_public_key + '\n').encode()
        self.prepared = False
        self.applies = 0

    async def run(self, cmd, **kwargs):
        self.commands.append(cmd)
        if cmd.startswith('getent passwd '):
            return ExecResult(0 if self.account else 2, '', '')
        if cmd.startswith('python3 -c '):
            if self.account:
                raise ProvisionError('existing account refused')
            self.account = True
        return ExecResult(0, '', '')

    async def verify_management(self, node, settings):
        self.verifications += 1
        assert node.ssh_user == 'wgoctopus'

    async def close(self):
        pass


@pytest.fixture
def setup(session, crypto, monkeypatch):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    ssh = FakeSSH()
    with factory.begin() as s:
        node = Node(name='cleanup-runner', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'), ssh_password_enc=crypto.encrypt('password'))
        s.add(node)
        s.flush()
        node_id = node.id
    async def read(client, user):
        context = {'account': {'name': 'root', 'uid': 0, 'gid': 0, 'home': '/root'},
                   'management_user': user, 'policy': {'usedns': 'no',
                   'authorizedkeyscommand': 'none', 'authorizedkeysfile': ['.ssh/authorized_keys']}}
        return PreimageRead('/root/.ssh/authorized_keys', context, '', ssh.image)
    async def status(client, plan):
        if not ssh.prepared:
            return 'unprepared'
        return 'postimage' if ssh.image == plan.postimage else 'preimage'
    async def prepare(client, plan):
        ssh.prepared = True
        return 'prepared'
    async def apply(client, plan):
        if ssh.image == plan.postimage:
            return 'already_applied'
        assert ssh.image == plan.preimage
        ssh.image = plan.postimage
        ssh.applies += 1
        return 'applied'
    async def confirm(client, plan):
        assert ssh.image == plan.postimage
        return 'already_applied'
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient
    for name, fn in [('read_preimage', read), ('status', status), ('prepare', prepare),
                     ('apply', apply), ('confirm', confirm)]:
        monkeypatch.setattr(SshCleanupClient, name, fn)
    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: ssh,
                             steps=[Step('management user', mgmt_user), Step('host security', harden)])
    return factory, runner, ssh, node_id


def test_concurrent_job_creation_allows_only_one_active_job(setup):
    factory, runner, _ssh, node_id = setup
    ready = Barrier(2)

    def create():
        ready.wait(timeout=10)
        try:
            return runner.create_job(node_id)
        except ProvisionError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(create) for _ in range(2)]
        outcomes = [future.result(timeout=20) for future in futures]

    assert sum(isinstance(outcome, int) for outcome in outcomes) == 1
    assert outcomes.count('provisioning already in progress') == 1
    with factory() as db:
        jobs = db.query(ProvisionJob).filter_by(node_id=node_id).all()
        assert len(jobs) == 1
        assert jobs[0].state == 'queued'


def test_fenced_job_creation_checks_and_persists_generation(setup):
    from wgoctopus_orch.node_fence import acquire_node_fence

    factory, runner, ssh, node_id = setup
    fence = acquire_node_fence(factory.kw['bind'], str(node_id), str(uuid4()))
    with pytest.raises(ProvisionError, match='node fence'):
        runner.create_job(node_id, fence=replace(fence, generation=fence.generation + 1))
    with pytest.raises(ProvisionError, match='node fence'):
        runner.create_job(node_id, fence=replace(fence, node_id='another-node'))
    with factory() as db:
        assert db.query(ProvisionJob).filter_by(node_id=node_id).count() == 0

    job_id = runner.create_job(node_id, fence=fence)
    with factory() as db:
        job = db.get(ProvisionJob, job_id)
        assert (job.fence_owner, job.fence_generation) == (fence.owner, fence.generation)
    with pytest.raises(ProvisionError, match='fenced provisioning jobs are not supported'):
        asyncio.run(runner.run_job(job_id))
    assert ssh.commands == []


def test_concurrent_fenced_job_creation_commits_one_identity(setup):
    from wgoctopus_orch.node_fence import acquire_node_fence

    factory, runner, _ssh, node_id = setup
    fence = acquire_node_fence(factory.kw['bind'], str(node_id), str(uuid4()))
    ready = Barrier(2)

    def create():
        ready.wait(timeout=10)
        try:
            return runner.create_job(node_id, fence=fence)
        except ProvisionError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: create(), range(2)))
    assert sum(isinstance(outcome, int) for outcome in outcomes) == 1
    assert outcomes.count('provisioning already in progress') == 1
    with factory() as db:
        jobs = db.query(ProvisionJob).filter_by(node_id=node_id).all()
        assert len(jobs) == 1
        assert (jobs[0].fence_owner, jobs[0].fence_generation) == (fence.owner, fence.generation)


def test_stale_and_current_fence_compete_to_create_job(setup):
    from wgoctopus_orch.node_fence import acquire_node_fence

    factory, runner, ssh, node_id = setup
    engine = factory.kw['bind']
    stale = acquire_node_fence(engine, str(node_id), str(uuid4()))
    with engine.begin() as connection:
        connection.execute(text(
            "UPDATE node_operation_fence SET expires_at = '2000-01-01 00:00:00' WHERE node_id = :node"
        ), {'node': str(node_id)})
    current = acquire_node_fence(engine, str(node_id), str(uuid4()))
    assert current.generation > stale.generation
    ready = Barrier(2)

    def create(fence):
        ready.wait(timeout=10)
        try:
            return runner.create_job(node_id, fence=fence)
        except ProvisionError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        old_future = pool.submit(create, stale)
        new_future = pool.submit(create, current)
        old_result = old_future.result(timeout=20)
        new_result = new_future.result(timeout=20)
    assert old_result == 'provisioning node fence is invalid or no longer live'
    assert isinstance(new_result, int)
    with factory() as db:
        jobs = db.query(ProvisionJob).filter_by(node_id=node_id).all()
        assert len(jobs) == 1
        assert (jobs[0].fence_owner, jobs[0].fence_generation) == (current.owner, current.generation)
    assert ssh.commands == []


def test_fenced_queued_cancellation_is_single_transition(setup):
    from wgoctopus_orch.node_fence import acquire_node_fence

    factory, runner, ssh, node_id = setup
    fence = acquire_node_fence(factory.kw['bind'], str(node_id), str(uuid4()))
    job_id = runner.create_job(node_id, fence=fence)
    ready = Barrier(2)

    def cancel():
        ready.wait(timeout=10)
        try:
            runner.cancel_fenced_queued(job_id, fence)
            return 'cancelled'
        except ProvisionError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: cancel(), range(2)))
    assert sorted(results) == ['cancelled', 'only queued fenced jobs can be cancelled']
    with factory() as db:
        job = db.get(ProvisionJob, job_id)
        assert job.state == 'cancelled'
        assert (job.fence_owner, job.fence_generation) == (fence.owner, fence.generation)
    assert ssh.commands == []


def test_fenced_cancellation_rechecks_after_waiting_for_replacement(setup):
    from wgoctopus_orch.node_fence import acquire_node_fence

    factory, runner, ssh, node_id = setup
    engine = factory.kw['bind']
    fence = acquire_node_fence(engine, str(node_id), str(uuid4()))
    job_id = runner.create_job(node_id, fence=fence)
    attempting = Event()

    def observe_begin(_conn, _cursor, statement, _parameters, _context, _executemany):
        if statement == 'BEGIN IMMEDIATE':
            attempting.set()

    def cancel():
        with pytest.raises(ProvisionError, match='node fence'):
            runner.cancel_fenced_queued(job_id, fence)

    with engine.connect() as connection:
        connection.exec_driver_sql('BEGIN IMMEDIATE')
        connection.execute(text(
            'UPDATE node_operation_fence SET owner = :owner, generation = generation + 1 '
            'WHERE node_id = :node'
        ), {'owner': str(uuid4()), 'node': str(node_id)})
        event.listen(engine, 'before_cursor_execute', observe_begin)
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(cancel)
                assert attempting.wait(timeout=10)
                connection.commit()
                future.result(timeout=20)
        finally:
            event.remove(engine, 'before_cursor_execute', observe_begin)

    with factory() as db:
        job = db.get(ProvisionJob, job_id)
        assert job.state == 'queued'
        assert (job.fence_owner, job.fence_generation) == (fence.owner, fence.generation)
    assert ssh.commands == []


def test_stale_and_replacement_fences_cannot_cancel_old_job(setup):
    from wgoctopus_orch.node_fence import acquire_node_fence

    factory, runner, ssh, node_id = setup
    engine = factory.kw['bind']
    old = acquire_node_fence(engine, str(node_id), str(uuid4()))
    job_id = runner.create_job(node_id, fence=old)
    with engine.begin() as connection:
        connection.execute(text(
            "UPDATE node_operation_fence SET expires_at = '2000-01-01 00:00:00' WHERE node_id = :node"
        ), {'node': str(node_id)})
    new = acquire_node_fence(engine, str(node_id), str(uuid4()))
    ready = Barrier(2)

    def cancel(fence):
        ready.wait(timeout=10)
        try:
            runner.cancel_fenced_queued(job_id, fence)
        except ProvisionError as exc:
            return str(exc)
        return 'unexpected success'

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(cancel, (old, new)))
    assert results == ['provisioning node fence is invalid or no longer live',
                       'provisioning job fence does not match']
    with factory() as db:
        assert db.get(ProvisionJob, job_id).state == 'queued'
    assert ssh.commands == []


def test_fenced_claim_racing_replacement_never_starts(setup):
    from wgoctopus_orch.node_fence import acquire_node_fence

    factory, runner, ssh, node_id = setup
    engine = factory.kw['bind']
    original = acquire_node_fence(engine, str(node_id), str(uuid4()))
    job_id = runner.create_job(node_id, fence=original)
    ready = Barrier(2)

    def claim():
        ready.wait(timeout=10)
        with pytest.raises(ProvisionError, match='fenced provisioning jobs are not supported'):
            asyncio.run(runner.run_job(job_id))

    def replace_fence():
        ready.wait(timeout=10)
        with engine.begin() as connection:
            connection.execute(text(
                "UPDATE node_operation_fence SET expires_at = '2000-01-01 00:00:00' WHERE node_id = :node"
            ), {'node': str(node_id)})
        return acquire_node_fence(engine, str(node_id), str(uuid4()))

    with ThreadPoolExecutor(max_workers=2) as pool:
        claim_future = pool.submit(claim)
        replacement_future = pool.submit(replace_fence)
        claim_future.result(timeout=20)
        replacement = replacement_future.result(timeout=20)

    assert replacement.generation > original.generation
    with factory() as db:
        job = db.get(ProvisionJob, job_id)
        assert job.state == 'queued'
        assert (job.fence_owner, job.fence_generation) == (original.owner, original.generation)
    assert ssh.commands == []


@pytest.mark.parametrize('owner,generation', [
    ('00000000-0000-0000-0000-000000000001', 1),
    ('00000000-0000-0000-0000-000000000001', None),
    (None, 1),
])
def test_fenced_job_never_starts_without_full_protocol(setup, owner, generation):
    factory, runner, ssh, node_id = setup
    job_id = runner.create_job(node_id)
    with factory.begin() as db:
        job = db.get(ProvisionJob, job_id)
        job.fence_owner = owner
        job.fence_generation = generation

    with pytest.raises(ProvisionError, match='fenced provisioning jobs are not supported'):
        asyncio.run(runner.run_job(job_id))

    with factory() as db:
        assert db.get(ProvisionJob, job_id).state == 'queued'
    assert ssh.commands == []


@pytest.mark.parametrize(('owner', 'generation'), [
    ('00000000-0000-0000-0000-000000000001', 1),
    ('00000000-0000-0000-0000-000000000001', None),
    (None, 1),
])
def test_restart_preserves_fenced_running_job(setup, owner, generation):
    factory, runner, ssh, node_id = setup
    job_id = runner.create_job(node_id)
    with factory.begin() as db:
        job = db.get(ProvisionJob, job_id)
        job.state = 'running'
        job.fence_owner = owner
        job.fence_generation = generation

    runner.recover_interrupted()

    with factory() as db:
        job = db.get(ProvisionJob, job_id)
        assert job.state == 'running'
        assert job.finished_at is None
    assert ssh.commands == []


def test_restart_marks_unfenced_running_job_failed(setup):
    factory, runner, _, node_id = setup
    job_id = runner.create_job(node_id)
    with factory.begin() as db:
        db.get(ProvisionJob, job_id).state = 'running'

    runner.recover_interrupted()

    with factory() as db:
        job = db.get(ProvisionJob, job_id)
        assert job.state == 'failed'
        assert job.error == 'interrupted by restart'
        assert job.finished_at is not None


def run(runner, node_id, hardening, retry_of_job_id=None):
    job = runner.create_job(node_id, {'harden': hardening, 'bootstrap_auth_policy': 'keyonly'},
                            retry_of_job_id=retry_of_job_id)
    asyncio.run(runner.run_job(job))
    return job


def test_root_key_handoff_and_cleanup(setup):
    factory, runner, ssh, node_id = setup
    job = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'succeeded'
        assert s.get(ProvisionHandoff, node_id).status == 'completed'
        assert s.get(ProvisionCleanupIntent, node_id) is not None
    assert ssh.image == b''
    assert ssh.applies == 1
    assert ssh.verifications == 3


def test_completion_failure_retries_without_second_edit(setup):
    factory, runner, ssh, node_id = setup
    failures = []

    def fail_completion(session):
        if any(isinstance(row, ProvisionHandoff) and row.status == 'completed'
               for row in session.dirty) and not failures:
            assert ssh.applies == 1
            failures.append(True)
            raise RuntimeError('completion commit failed')

    event.listen(Session, 'before_commit', fail_completion)
    try:
        job = run(runner, node_id, True)
    finally:
        event.remove(Session, 'before_commit', fail_completion)
    with factory() as s:
        assert failures == [True]
        assert s.get(ProvisionJob, job).state == 'failed'
        assert s.get(ProvisionHandoff, node_id).status != 'completed'
        intent_key = s.get(ProvisionCleanupIntent, node_id).intent_key
        private = s.get(Node, node_id).ssh_private_key_enc
    retry = run(runner, node_id, True, retry_of_job_id=job)
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
        assert s.get(ProvisionHandoff, node_id).status == 'completed'
        assert s.get(ProvisionCleanupIntent, node_id).intent_key == intent_key
        assert s.get(Node, node_id).ssh_private_key_enc == private
        assert s.get(ProvisionCandidate, node_id) is None
    assert ssh.applies == 1


def test_harden_false_keeps_bootstrap(setup):
    factory, runner, ssh, node_id = setup
    original = ssh.image
    job = run(runner, node_id, False)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'succeeded'
        assert s.get(ProvisionCleanupIntent, node_id) is None
    assert ssh.image == original
    assert ssh.applies == 0


def test_existing_admin_refused_before_changes(setup):
    factory, runner, ssh, node_id = setup
    ssh.account = True
    job = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'failed'
        assert s.get(ProvisionHandoff, node_id) is None
    assert ssh.applies == 0


def test_disconnect_after_apply_reconciles(setup, monkeypatch):
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient
    factory, runner, ssh, node_id = setup
    original = SshCleanupClient.apply

    async def disconnect(client, plan):
        result = await original(client, plan)
        if result == 'applied':
            raise ConnectionError('lost response')
        return result

    monkeypatch.setattr(SshCleanupClient, 'apply', disconnect)
    job = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'succeeded'
        assert s.get(ProvisionHandoff, node_id).status == 'completed'
        assert s.get(ProvisionCleanupIntent, node_id) is not None
    assert ssh.applies == 1


def test_verification_failure_after_apply_retries(setup):
    factory, runner, ssh, node_id = setup
    original = ssh.verify_management

    async def fail_after_apply(node, settings):
        if ssh.applies:
            raise ProvisionError('verification failed')
        await original(node, settings)

    ssh.verify_management = fail_after_apply
    job = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'failed'
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
        intent = s.get(ProvisionCleanupIntent, node_id).intent_key
    ssh.verify_management = original
    retry = run(runner, node_id, True, retry_of_job_id=job)
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
        assert s.get(ProvisionCleanupIntent, node_id).intent_key == intent
    assert ssh.applies == 1


def test_completed_handoff_retry_does_not_rotate(setup):
    factory, runner, ssh, node_id = setup
    run(runner, node_id, True)
    with factory() as s:
        key = s.get(Node, node_id).ssh_private_key_enc
    retry = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
        assert s.get(Node, node_id).ssh_private_key_enc == key
        assert s.get(ProvisionCandidate, node_id) is None
    assert ssh.applies == 1


def test_unknown_status_fails_closed(setup, monkeypatch):
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient
    factory, runner, ssh, node_id = setup

    async def unknown(client, plan):
        return 'unexpected'

    monkeypatch.setattr(SshCleanupClient, 'status', unknown)
    job = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'failed'
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
    assert ssh.applies == 0


def test_cancelled_job_releases_claim(setup):
    factory, runner, _ssh, node_id = setup
    started = asyncio.Event()

    async def blocking(ctx):
        started.set()
        await asyncio.Event().wait()

    runner.steps = [Step('blocking', blocking)]
    job = runner.create_job(node_id)

    async def cancel():
        task = asyncio.create_task(runner.run_job(job))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancel())
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'cancelled'
    assert runner.create_job(node_id)


def test_concurrent_jobs_do_not_both_run(setup):
    factory, runner, _ssh, node_id = setup
    started = asyncio.Event()
    release = asyncio.Event()
    entered = []

    async def blocking(ctx):
        entered.append(True)
        started.set()
        await release.wait()

    runner.steps = [Step('blocking', blocking)]
    first = runner.create_job(node_id)
    with factory.begin() as s:
        second = ProvisionJob(node_id=node_id, state='queued', options={})
        s.add(second)
        s.flush()
        second_id = second.id

    async def compete():
        task = asyncio.create_task(runner.run_job(first))
        await started.wait()
        await asyncio.gather(runner.run_job(first), runner.run_job(second_id))
        release.set()
        await task

    asyncio.run(compete())
    assert entered == [True]
    with factory() as s:
        assert s.get(ProvisionJob, first).state == 'succeeded'
        assert s.get(ProvisionJob, second_id).state == 'queued'


def test_failure_after_handoff_reuses_committed_key(setup, monkeypatch):
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient
    factory, runner, ssh, node_id = setup
    original = SshCleanupClient.read_preimage

    async def fail_read(client, user):
        raise ConnectionError('disconnected before cleanup')

    monkeypatch.setattr(SshCleanupClient, 'read_preimage', fail_read)
    job = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'failed'
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
        key = s.get(Node, node_id).ssh_private_key_enc
        assert s.get(ProvisionCandidate, node_id) is None
    monkeypatch.setattr(SshCleanupClient, 'read_preimage', original)
    with pytest.raises(ProvisionError, match='cleanup recovery context unavailable'):
        run(runner, node_id, True, retry_of_job_id=job)
    with factory() as s:
        assert s.get(Node, node_id).ssh_private_key_enc == key
        assert s.get(ProvisionCandidate, node_id) is None
    assert ssh.applies == 0


def test_snapshot_repr_redacts_keys_and_content():
    from wgoctopus_orch.provision_cleanup_transport import Snapshot
    value = repr(Snapshot(b'secret-content', 'bootstrap-secret', 'management-secret', {}))
    assert 'secret' not in value


def _process_claim_worker(url, key, job_id, entered, release, errors):
    from wgoctopus_orch.crypto import Crypto
    from wgoctopus_orch.db import make_engine, make_session_factory

    engine = make_engine(url)
    crypto = Crypto(key)

    async def blocking(ctx):
        entered.put(job_id)
        await asyncio.to_thread(release.wait, 15)

    try:
        runner = ProvisionRunner(make_session_factory(engine), crypto, crypto,
                                 executor_factory=lambda *_: FakeSSH(),
                                 steps=[Step('blocking', blocking)])
        asyncio.run(runner.run_job(job_id))
    except Exception as exc:  # noqa: BLE001
        errors.put(repr(exc))
    finally:
        engine.dispose()


def test_file_sqlite_claim_across_processes(session, crypto, master_key):
    import multiprocessing
    import queue

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='process-claim', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        jobs = [ProvisionJob(node_id=node.id, state='queued', options={}) for _ in range(2)]
        s.add_all(jobs)
        s.flush()
        job_ids = [job.id for job in jobs]
        s.add_all(ProvisionStep(job_id=job_id, seq=0, name="blocking", state="pending") for job_id in job_ids)
    context = multiprocessing.get_context('spawn')
    entered, errors = context.Queue(), context.Queue()
    release = context.Event()
    url = str(session.get_bind().url)
    processes = [context.Process(target=_process_claim_worker,
                 args=(url, master_key, job_id, entered, release, errors)) for job_id in job_ids]
    try:
        for process in processes:
            process.start()
        winner = entered.get(timeout=15)
        with pytest.raises(queue.Empty):
            entered.get(timeout=2)
        with factory() as s:
            assert s.get(ProvisionJob, winner).state == 'running'
            assert s.get(ProvisionJob, next(i for i in job_ids if i != winner)).state == 'queued'
    finally:
        release.set()
        for process in processes:
            process.join(timeout=20)
            if process.is_alive():
                process.terminate()
                process.join()
    assert [process.exitcode for process in processes] == [0, 0]
    with pytest.raises(queue.Empty):
        errors.get(timeout=1)


def test_data_key_rotation_preserves_pending_provisioning(session, tmp_path, monkeypatch):
    from cryptography.fernet import Fernet

    from wgoctopus_orch.keystore import load_crypto, rotate_data_key

    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', Fernet.generate_key().decode())
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    crypto = load_crypto(factory, tmp_path)
    with factory.begin() as s:
        node = Node(name='rotation', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        node_id = node.id
        s.add(ProvisionCandidate(node_id=node_id, context_hash='context', public_key='public',
                                 fingerprint='fingerprint', private_key_enc=crypto.encrypt('candidate')))
        s.add(ProvisionCleanupIntent(node_id=node_id, intent_key='intent', original_host='host',
              original_port=22, bootstrap_user='root', bootstrap_fingerprint='bootstrap',
              management_user='manager', management_fingerprint='manager', preimage_digest='pre',
              postimage_digest='post', recovery_payload_enc=crypto.encrypt('recovery')))
    result = rotate_data_key(factory, tmp_path)
    assert result['reencrypted']['provision_candidates'] == 1
    assert result['reencrypted']['provision_cleanup_intents'] == 1
    rotated = load_crypto(factory, tmp_path)
    with factory() as s:
        assert rotated.decrypt(s.get(ProvisionCandidate, node_id).private_key_enc) == 'candidate'
        assert rotated.decrypt(s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc) == 'recovery'


def test_data_key_rotation_before_migration_0032(session, tmp_path, monkeypatch):
    from cryptography.fernet import Fernet
    from sqlalchemy import text

    from wgoctopus_orch.keystore import load_crypto, rotate_data_key, rotation_report

    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', Fernet.generate_key().decode())
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    crypto = load_crypto(factory, tmp_path)
    with factory.begin() as s:
        s.execute(text('DROP TABLE provision_candidates'))
        s.execute(text('DROP TABLE provision_cleanup_intents'))
        node = Node(name='old-schema', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('old-token'))
        s.add(node)
        s.flush()
        node_id = node.id
    rotate_data_key(factory, tmp_path)
    rotated = load_crypto(factory, tmp_path)
    with factory() as s:
        assert rotated.decrypt(s.get(Node, node_id).agent_token_enc) == 'old-token'
    assert 'provision_candidates.private_key_enc' not in rotation_report(factory)['manual_db']


@pytest.mark.parametrize('drift', [
    'host', 'port', 'user', 'private', 'public', 'intent_host', 'intent_user',
    'intent_fingerprint', 'intent_payload', 'missing_intent',
])
def test_completed_handoff_refuses_drift_before_connect(setup, crypto, drift):
    factory, runner, _ssh, node_id = setup
    run(runner, node_id, True)
    other = asyncssh.generate_private_key('ssh-ed25519')
    with factory.begin() as s:
        node = s.get(Node, node_id)
        intent = s.get(ProvisionCleanupIntent, node_id)
        if drift == 'host':
            node.ssh_host = 'changed-host'
        elif drift == 'port':
            node.ssh_port = 2222
        elif drift == 'user':
            node.ssh_user = 'changed-user'
        elif drift == 'private':
            node.ssh_private_key_enc = crypto.encrypt(other.export_private_key().decode())
        elif drift == 'public':
            node.ssh_public_key = other.export_public_key().decode().strip()
        elif drift == 'intent_host':
            intent.original_host = 'changed-host'
        elif drift == 'intent_user':
            intent.management_user = 'changed-user'
        elif drift == 'intent_fingerprint':
            intent.management_fingerprint = other.get_fingerprint()
        elif drift == 'intent_payload':
            intent.recovery_payload_enc = crypto.encrypt('{}')
        else:
            s.delete(intent)
    calls = []
    runner.executor_factory = lambda *_: calls.append('connected')
    async def later(ctx):
        calls.append('later')
    runner.steps.append(Step('later', later))
    job = run(runner, node_id, False)
    with factory() as s:
        result = s.get(ProvisionJob, job)
        assert result.state == 'failed'
        assert 'manual reconciliation required' in result.error
    assert calls == []


def test_completed_handoff_retry_accepts_hardening_disabled(setup):
    factory, runner, ssh, node_id = setup
    run(runner, node_id, True)
    retry = run(runner, node_id, False)
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
    assert ssh.applies == 1


@pytest.mark.parametrize('damage', ['account', 'policy', 'preimage'])
def test_completed_handoff_rejects_tampered_recovery_payload(setup, crypto, damage):
    import base64
    import hashlib
    import json

    factory, runner, _ssh, node_id = setup
    run(runner, node_id, True)
    with factory.begin() as s:
        intent = s.get(ProvisionCleanupIntent, node_id)
        payload = json.loads(crypto.decrypt(intent.recovery_payload_enc))
        if damage in ('account', 'policy'):
            del payload['context'][damage]
        else:
            payload['preimage'] = base64.b64encode(b'tampered').decode()
        identity = {key: payload[key] for key in ('context', 'keys', 'pre', 'post')}
        identity['intent_id'] = payload['intent_id']
        def canonical(obj):
            return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False)
        payload['intent_digest'] = hashlib.sha256(canonical(identity).encode()).hexdigest()
        intent.recovery_payload_enc = crypto.encrypt(canonical(payload))
    calls = []
    runner.executor_factory = lambda *_: calls.append('connected')
    job = run(runner, node_id, False)
    with factory() as s:
        result = s.get(ProvisionJob, job)
        assert result.state == 'failed'
        assert 'manual reconciliation required' in result.error
    assert calls == []


def test_completed_handoff_direct_drift_before_finish_fails(setup):
    factory, runner, _ssh, node_id = setup
    run(runner, node_id, True)
    async def drift(_ctx):
        with factory.begin() as s:
            s.get(Node, node_id).ssh_host = 'changed-during-job'
    runner.steps.append(Step('drift', drift))
    job = run(runner, node_id, False)
    with factory() as s:
        result = s.get(ProvisionJob, job)
        assert result.state == 'failed'
        assert 'identity changed' in result.error


@pytest.mark.parametrize('field', [
    'ssh_host', 'ssh_port', 'ssh_user', 'ssh_private_key', 'ssh_public_key', 'ssh_password',
])
@pytest.mark.parametrize('state', ['queued', 'running'])
def test_api_rejects_identity_patch_during_job(tmp_path, crypto, monkeypatch, field, state):
    from fastapi.testclient import TestClient
    from test_smoke import BEARER, build

    from wgoctopus_orch import service

    app, factory, engine = build(tmp_path, crypto, monkeypatch)
    key = asyncssh.generate_private_key('ssh-ed25519')
    values = {'ssh_host': 'other-host', 'ssh_port': 2222, 'ssh_user': 'other-user',
              'ssh_private_key': key.export_private_key().decode(),
              'ssh_public_key': key.export_public_key().decode().strip(), 'ssh_password': 'other-password'}
    with TestClient(app) as client:
        with factory.begin() as s:
            node = service.create_node(s, 'guarded', 'host', 'root', crypto=crypto)
            node_id = node.id
            s.add(ProvisionJob(node_id=node_id, state=state, options={}))
        response = client.patch(f'/v1/nodes/{node_id}', json={field: values[field]}, headers=BEARER)
        assert response.status_code == 409, response.text
        unchanged = client.patch(f'/v1/nodes/{node_id}', json={'ssh_host': 'host'}, headers=BEARER)
        assert unchanged.status_code == 200, unchanged.text
    engine.dispose()


def test_api_identity_patch_rejected_after_completed_validation(setup, crypto, monkeypatch):
    from fastapi.testclient import TestClient
    from test_smoke import BEARER, RecordingReconciler

    from wgoctopus_orch.api import create_app

    factory, runner, _ssh, node_id = setup
    run(runner, node_id, True)
    monkeypatch.setenv('WGOCTOPUS_API_TOKEN', 'test-admin-token')
    app = create_app(session_factory=factory, reconciler=RecordingReconciler(), crypto=crypto, migrate=False)
    async def patch_during_step(_ctx):
        key = asyncssh.generate_private_key('ssh-ed25519')
        for change in ({'ssh_host': 'changed'}, {'ssh_user': 'changed'},
                       {'ssh_private_key': key.export_private_key().decode()}):
            response = client.patch(f'/v1/nodes/{node_id}', json=change, headers=BEARER)
            assert response.status_code == 409, response.text
    runner.steps.append(Step('patch_attempt', patch_during_step))
    with TestClient(app) as client:
        job = run(runner, node_id, False)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'succeeded'
        assert s.get(Node, node_id).ssh_host == 'host'


@pytest.mark.parametrize('enabled', [True, False])
def test_fail2ban_registered_step_runs_after_handoff(setup, enabled):
    from wgoctopus_orch.provision_steps import STEPS, fail2ban

    factory, runner, ssh, node_id = setup

    async def distro(ctx):
        ctx.extra['distro'] = 'debian'

    runner.steps = [Step('detect', distro),
                    *(step for step in STEPS if step.fn in (mgmt_user, harden, fail2ban))]
    job = run(runner, node_id, enabled)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'succeeded'
        rows = s.query(ProvisionStep).filter_by(job_id=job).order_by(ProvisionStep.seq).all()
        assert rows[-1].state == ('ok' if enabled else 'skipped')
    assert any('install -y fail2ban' in cmd for cmd in ssh.commands) is enabled


def test_retry_after_refused_cleanup_preserves_handoff_journal(setup, first_install, monkeypatch):  # noqa: F811
    import json
    import shlex

    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    factory, runner, ssh, node_id = setup
    helper, parent, commands = first_install
    original_run = ssh.run
    original_read = SshCleanupClient.read_preimage
    installed_keys = []

    async def install_with_journal(cmd, **kwargs):
        if cmd.startswith('python3 -c '):
            installed_keys.append(kwargs['stdin'])
            helper.create(shlex.split(cmd)[-1], kwargs['stdin'])
            return ExecResult(0, '', '')
        return await original_run(cmd, **kwargs)

    async def refused(client, user):
        raise ProvisionError('remote operation refused')

    ssh.run = install_with_journal
    monkeypatch.setattr(SshCleanupClient, 'read_preimage', refused)
    first = run(runner, node_id, True)
    journal_path = parent.parent / 'state/wgoctopus.json'
    journal = journal_path.read_bytes()
    assert json.loads(journal)['phase'] == 'handoff'
    with factory() as s:
        assert s.get(ProvisionJob, first).state == 'failed'
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
        key = s.get(Node, node_id).ssh_private_key_enc
        assert s.get(ProvisionCandidate, node_id) is None
    with pytest.raises(ValueError, match='nonretryable phase'):
        helper.create('wgoctopus', installed_keys[0])
    assert journal_path.read_bytes() == journal

    monkeypatch.setattr(SshCleanupClient, 'read_preimage', original_read)
    with pytest.raises(ProvisionError, match='cleanup recovery context unavailable'):
        run(runner, node_id, True, retry_of_job_id=first)
    with factory() as s:
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
        assert s.get(Node, node_id).ssh_private_key_enc == key
        assert s.get(ProvisionCandidate, node_id) is None
    assert len(installed_keys) == 1
    assert journal_path.read_bytes() == journal
    assert (parent / 'wgoctopus/.ssh/authorized_keys').read_bytes() == installed_keys[0]
    assert sum(c[0] == 'useradd' and c[1] != '-D' for c in commands) == 1
    assert ssh.applies == 0


@pytest.mark.parametrize('auth_method', ['unknown', 'password'])
def test_unproven_bootstrap_ownership_preserves_key_with_reason(setup, auth_method):
    factory, runner, ssh, node_id = setup
    ssh.bootstrap_auth_method = auth_method
    original_image = ssh.image
    job = run(runner, node_id, True)

    with factory() as s:
        result = s.get(ProvisionJob, job)
        assert result.state == 'failed'
        assert 'ownership is unproven' in result.error
        assert 'key retained' in result.error
        assert 'reconcile access manually' in result.error
        assert s.get(ProvisionHandoff, node_id).status == 'manual_action'
        assert s.get(ProvisionCleanupIntent, node_id) is None
        assert s.get(Node, node_id).ssh_private_key_enc
    assert ssh.image == original_image
    assert ssh.applies == 0
    assert ssh.verifications == 1


def test_cleanup_follows_health_check():
    from wgoctopus_orch.provision_steps import STEPS, wait_healthy

    assert [step.fn for step in STEPS].index(wait_healthy) < [step.fn for step in STEPS].index(harden)


def test_pending_handoff_retries_setup_before_cleanup(setup):
    factory, runner, ssh, node_id = setup
    calls = []
    failed = False

    async def setup_step(ctx):
        nonlocal failed
        calls.append('setup')
        if not failed:
            failed = True
            raise ProvisionError('setup failed')

    runner.steps = [Step('management user', mgmt_user), Step('setup', setup_step), Step('host security', harden)]
    first = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, first).state == 'failed'
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
    assert ssh.applies == 0
    with pytest.raises(ProvisionError, match='ambiguous interrupted mutation'):
        run(runner, node_id, True, retry_of_job_id=first)
    with factory() as s:
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
    assert calls == ['setup']
    assert ssh.applies == 0
    assert ssh.verifications >= 1


def test_explicit_retry_recovers_after_removal(setup):
    factory, runner, ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    failures = []

    def fail_completion(session):
        if any(isinstance(row, ProvisionHandoff) and row.status == 'completed'
               for row in session.dirty) and not failures:
            failures.append(True)
            raise RuntimeError('completion failed')

    event.listen(Session, 'before_commit', fail_completion)
    try:
        parent = run(runner, node_id, True)
    finally:
        event.remove(Session, 'before_commit', fail_completion)
    retry = runner.create_job(node_id, {'harden': True, 'bootstrap_auth_policy': 'keyonly'},
                              retry_of_job_id=parent)
    asyncio.run(runner.run_job(retry))
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
        rows = s.query(ProvisionStep).filter_by(job_id=retry).order_by(ProvisionStep.seq).all()
        assert [row.state for row in rows] == ['ok', 'ok']
        assert rows[0].started_at is None
        assert s.get(ProvisionHandoff, node_id).status == 'completed'
    assert ssh.applies == 1
    assert ssh.verifications >= 4


def test_retry_multiple_generations_after_removal(setup):
    factory, runner, ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    failures = []

    def fail_completion(session):
        if any(isinstance(row, ProvisionHandoff) and row.status == 'completed'
               for row in session.dirty) and len(failures) < 2:
            failures.append(True)
            raise RuntimeError('completion failed')

    options = {'harden': True, 'bootstrap_auth_policy': 'keyonly'}
    event.listen(Session, 'before_commit', fail_completion)
    try:
        first = run(runner, node_id, True)
        second = runner.create_job(node_id, options, retry_of_job_id=first)
        asyncio.run(runner.run_job(second))
    finally:
        event.remove(Session, 'before_commit', fail_completion)
    third = runner.create_job(node_id, options, retry_of_job_id=second)
    asyncio.run(runner.run_job(third))
    with factory() as s:
        assert s.get(ProvisionJob, first).state == 'failed'
        assert s.get(ProvisionJob, second).state == 'failed'
        assert s.get(ProvisionJob, third).state == 'succeeded'
        assert s.get(ProvisionHandoff, node_id).origin_job_id == first
        steps = s.query(ProvisionStep).filter_by(job_id=third).order_by(ProvisionStep.seq).all()
        assert steps[0].state == 'ok' and steps[0].started_at is None
    assert failures == [True, True]
    assert ssh.applies == 1


def test_retry_after_completed_cleanup_and_failed_result(setup):
    factory, runner, ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    failures = []

    def fail_result(session, flush_context, instances):
        if any(isinstance(row, ProvisionJob) and row.state == 'succeeded'
               for row in session.dirty) and not failures:
            failures.append(True)
            raise RuntimeError('result commit failed')

    event.listen(Session, 'before_flush', fail_result)
    try:
        first = run(runner, node_id, True)
    finally:
        event.remove(Session, 'before_flush', fail_result)
    options = {'harden': True, 'bootstrap_auth_policy': 'keyonly'}
    retry = runner.create_job(node_id, options, retry_of_job_id=first)
    asyncio.run(runner.run_job(retry))
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
        steps = s.query(ProvisionStep).filter_by(job_id=retry).order_by(ProvisionStep.seq).all()
        assert [step.state for step in steps] == ['ok', 'ok']
        assert all(step.started_at is None for step in steps)
    assert failures == [True]
    assert ssh.applies == 1
