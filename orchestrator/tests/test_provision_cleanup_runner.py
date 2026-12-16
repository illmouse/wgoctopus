import asyncio

import asyncssh
import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker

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
        assert ssh.image == plan.preimage
        ssh.image = plan.postimage
        ssh.applies += 1
        return 'applied'
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient
    for name, fn in [('read_preimage', read), ('status', status), ('prepare', prepare), ('apply', apply)]:
        monkeypatch.setattr(SshCleanupClient, name, fn)
    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: ssh,
                             steps=[Step('management', mgmt_user), Step('security', harden)])
    return factory, runner, ssh, node_id


def run(runner, node_id, hardening):
    job = runner.create_job(node_id, {'harden': hardening, 'bootstrap_auth_policy': 'keyonly'})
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
    retry = run(runner, node_id, True)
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
        await original(client, plan)
        raise ConnectionError('lost response')

    monkeypatch.setattr(SshCleanupClient, 'apply', disconnect)
    job = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'failed'
        intent = s.get(ProvisionCleanupIntent, node_id).intent_key
        key = s.get(Node, node_id).ssh_private_key_enc
    monkeypatch.setattr(SshCleanupClient, 'apply', original)
    retry = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
        assert s.get(ProvisionCleanupIntent, node_id).intent_key == intent
        assert s.get(Node, node_id).ssh_private_key_enc == key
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
    retry = run(runner, node_id, True)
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
    retry = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
        assert s.get(Node, node_id).ssh_private_key_enc == key
        assert s.get(ProvisionCandidate, node_id) is None
    assert ssh.applies == 1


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
