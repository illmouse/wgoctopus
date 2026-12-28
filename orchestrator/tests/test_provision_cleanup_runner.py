import asyncio

import asyncssh
import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session, sessionmaker
from test_provision_user_install import first_install, management_install  # noqa: F401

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
    conn = None

    def __init__(self):
        self.key = asyncssh.generate_private_key('ssh-ed25519')
        self.bootstrap_public_key = self.key.export_public_key().decode().strip()
        self.commands = []
        self.account = False
        self.trusted_account = False
        self.verifications = 0
        self.image = (self.bootstrap_public_key + '\n').encode()
        self.prepared = False
        self.applies = 0

    async def run(self, cmd, **kwargs):
        self.commands.append(cmd)
        if 'mktemp -d /tmp/wgoctopus-sshd.' in cmd:
            return ExecResult(0, '/tmp/wgoctopus-sshd.ABC123\n', '')
        if cmd.startswith("printf '%s'"):
            return ExecResult(0, '192.0.2.1 1234 192.0.2.2 22', '')
        if cmd.startswith('sshd -T'):
            return ExecResult(0, 'permitrootlogin no\n', '')
        if cmd.startswith('getent passwd ') and 'command -v openssl' in cmd:
            return ExecResult(0, '', '')
        if cmd.startswith('getent passwd '):
            return ExecResult(0 if self.account else 2, '', '')
        if cmd.startswith('python3 -c '):
            if self.account and not self.trusted_account:
                raise ProvisionError('existing account refused')
            self.account = True
            self.trusted_account = True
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




def test_snapshot_repr_redacts_keys_and_content():
    from wgoctopus_orch.provision_cleanup_transport import Snapshot
    value = repr(Snapshot(b'secret-content', 'bootstrap-secret', 'management-secret', {}))
    assert 'secret' not in value


def _process_claim_worker(url, key, job_id, entered, release, results):
    from wgoctopus_orch.crypto import Crypto
    from wgoctopus_orch.db import make_engine, make_session_factory

    engine = make_engine(url)
    crypto = Crypto(key)

    async def blocking(ctx):
        entered.put(job_id)
        if not await asyncio.to_thread(release.wait, 60):
            raise TimeoutError("parent did not release claim")

    try:
        runner = ProvisionRunner(make_session_factory(engine), crypto, crypto,
                                 executor_factory=lambda *_: FakeSSH(),
                                 steps=[Step('blocking', blocking)])
        asyncio.run(runner.run_job(job_id))
        results.put((job_id, None))
    except Exception as exc:  # noqa: BLE001
        results.put((job_id, repr(exc)))
    finally:
        engine.dispose()


def test_file_sqlite_claim_across_processes(session, crypto, master_key):
    import multiprocessing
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
    entered, results = context.Queue(), context.Queue()
    release = context.Event()
    url = str(session.get_bind().url)
    processes = [context.Process(target=_process_claim_worker,
                 args=(url, master_key, job_id, entered, release, results)) for job_id in job_ids]
    try:
        for process in processes:
            process.start()
        winner = entered.get(timeout=15)
        loser = next(i for i in job_ids if i != winner)
        # The competitor must finish while the winner still holds the claim.
        assert results.get(timeout=40) == (loser, None)
        with factory() as s:
            assert s.get(ProvisionJob, winner).state == 'running'
            assert s.get(ProvisionJob, loser).state == 'queued'
    finally:
        release.set()
        for process in processes:
            process.join(timeout=20)
            if process.is_alive():
                process.terminate()
                process.join()
    assert [process.exitcode for process in processes] == [0, 0]
    assert results.get(timeout=5) == (winner, None)
    with factory() as s:
        assert s.get(ProvisionJob, winner).state == "succeeded"
        assert s.get(ProvisionJob, loser).state == "queued"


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




def test_pending_handoff_runs_full_pipeline_and_requires_health(setup):
    factory, runner, _ssh, node_id = setup
    events = []
    failure = ['prepare']

    async def prepare(ctx):
        events.append('prepare')
        if failure[0] == 'prepare':
            raise ProvisionError('preparation failed')

    async def health(ctx):
        events.append('health')
        if failure[0] == 'health':
            raise ProvisionError('unhealthy')

    runner.steps = [Step('management', mgmt_user), Step('prepare', prepare),
                    Step('security', harden), Step('health', health)]
    job = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'failed'
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
    failure[0] = 'health'
    events.clear()
    retry = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'failed'
    assert events == ['prepare', 'health']
    failure[0] = None
    events.clear()
    retry = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
    assert events == ['prepare', 'health']


def test_hardening_preserves_bootstrap_and_retry_rotates_key(setup):
    factory, runner, ssh, node_id = setup
    original = ssh.image
    first = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, first).state == 'succeeded'
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
        assert s.get(ProvisionCleanupIntent, node_id) is None
        key = s.get(Node, node_id).ssh_private_key_enc
    retry = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
        assert s.get(Node, node_id).ssh_private_key_enc != key
        assert s.get(ProvisionCandidate, node_id) is None
    assert ssh.image == original
    assert ssh.applies == 0
    assert ssh.verifications >= 2


@pytest.mark.parametrize('field', ['ssh_host', 'ssh_port', 'ssh_private_key_enc', 'ssh_public_key'])
def test_handoff_rejects_endpoint_or_key_drift_before_connect(setup, crypto, field):
    factory, runner, _ssh, node_id = setup
    run(runner, node_id, True)
    other = asyncssh.generate_private_key('ssh-ed25519')
    values = {'ssh_host': 'changed', 'ssh_port': 2222,
              'ssh_private_key_enc': crypto.encrypt(other.export_private_key().decode()),
              'ssh_public_key': other.export_public_key().decode().strip()}
    with factory.begin() as s:
        setattr(s.get(Node, node_id), field, values[field])
    calls = []
    runner.executor_factory = lambda *_: calls.append('connected')
    job = run(runner, node_id, False)
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'failed'
        assert 'manual reconciliation required' in s.get(ProvisionJob, job).error
    assert calls == []
