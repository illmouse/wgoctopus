"""Compatibility coverage for legacy provisioning journals, not a reconstruction of jobs."""

import asyncio
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import (
    ProvisionCleanupIntent,
    ProvisionHandoff,
    ProvisionJob,
    ProvisionStep,
)
from wgoctopus_orch.provision import ProvisionError, ProvisionRunner, Step

FAILED_STEPS = [
    ('detect', 'ok'), ('packages', 'ok'), ('docker', 'ok'),
    ('management user', 'ok'), ('host security', 'failed'),
]
SUCCESS_STEPS = [
    ('detect', 'ok'), ('packages', 'skipped'), ('docker', 'skipped'),
    ('management user', 'skipped'), ('fail2ban', 'ok'), ('agent token', 'ok'),
    ('agent image', 'ok'), ('agent container', 'ok'), ('health check', 'ok'),
    ('host security', 'skipped'),
]


@pytest.fixture
def legacy_database(tmp_path):
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / 'alembic.ini'))
    config.set_main_option('script_location', str(root / 'migrations'))
    url = f"sqlite:///{tmp_path / 'legacy.db'}"
    config.set_main_option('sqlalchemy.url', url)
    command.upgrade(config, '0035_verified_bind_ack')
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO nodes (id, name, ssh_host, ssh_port, ssh_user, mgmt_mode, agent_port, agent_token_enc, protected, enabled, pinned, created_at) VALUES (1, 'legacy', 'example.invalid', 22, 'root', 'push', 18080, 'token', 0, 1, 0, CURRENT_TIMESTAMP)"))
        conn.execute(text("INSERT INTO provision_jobs (id, node_id, state, options, created_at) VALUES (16, 1, 'failed', '{}', CURRENT_TIMESTAMP), (20, 1, 'succeeded', '{}', CURRENT_TIMESTAMP)"))
        for job_id, steps in ((16, FAILED_STEPS), (20, SUCCESS_STEPS)):
            for seq, (name, state) in enumerate(steps):
                conn.execute(text("INSERT INTO provision_steps (job_id, seq, name, state, log) VALUES (:job, :seq, :name, :state, :log)"),
                             {'job': job_id, 'seq': seq, 'name': name, 'state': state, 'log': f'journal {job_id}/{seq}'})
        conn.execute(text("INSERT INTO provision_handoffs (node_id, bootstrap_user, bootstrap_auth_method, bootstrap_public_key, status, original_host, original_port, harden_opt_in) VALUES (1, 'root', 'unknown', NULL, 'manual_action', 'example.invalid', 22, NULL)"))
    command.upgrade(config, 'head')
    yield config, engine
    engine.dispose()


def assert_legacy_data(conn):
    assert conn.execute(text('SELECT id, state FROM provision_jobs WHERE id IN (16, 20) ORDER BY id')).all() == [(16, 'failed'), (20, 'succeeded')]
    for job_id, steps in ((16, FAILED_STEPS), (20, SUCCESS_STEPS)):
        rows = conn.execute(text('SELECT seq, name, state, log FROM provision_steps WHERE job_id=:job ORDER BY seq'), {'job': job_id}).all()
        assert rows == [(i, name, state, f'journal {job_id}/{i}') for i, (name, state) in enumerate(steps)]
    assert conn.execute(text('SELECT bootstrap_user, bootstrap_auth_method, bootstrap_public_key, status, harden_opt_in FROM provision_handoffs WHERE node_id=1')).one() == ('root', 'unknown', None, 'manual_action', None)
    assert conn.execute(text('SELECT count(*) FROM provision_cleanup_intents')).scalar_one() == 0
    assert conn.execute(text('PRAGMA foreign_key_check')).all() == []


def mark_history_no_effect(session):
    """Model terminal jobs with no remote mutation, not migrated unknown history."""
    for job_id in (16, 20):
        job = session.get(ProvisionJob, job_id)
        job.state = 'failed'
        job.preflight_no_effect = True
        for step in session.query(ProvisionStep).filter_by(job_id=job_id):
            if step.name not in ('detect', 'health check'):
                step.state = 'skipped'


def test_0035_upgrade_and_round_trip_preserve_unlinked_history(legacy_database):
    config, engine = legacy_database
    with engine.connect() as conn:
        assert_legacy_data(conn)
        assert conn.execute(text('SELECT id, run_kind, retry_of_job_id, checkpoint_context FROM provision_jobs ORDER BY id')).all() == [(16, None, None, None), (20, None, None, None)]
        assert conn.execute(text('SELECT origin_job_id FROM provision_handoffs')).scalar_one() is None
        assert conn.execute(text('SELECT count(*) FROM provision_steps WHERE outputs IS NOT NULL')).scalar_one() == 0
    command.downgrade(config, '0035_verified_bind_ack')
    with engine.connect() as conn:
        assert_legacy_data(conn)
    command.upgrade(config, 'head')
    with engine.connect() as conn:
        assert_legacy_data(conn)
        assert conn.execute(text('SELECT origin_job_id FROM provision_handoffs')).scalar_one() is None
        assert conn.execute(text('SELECT count(*) FROM provision_jobs WHERE run_kind IS NOT NULL OR retry_of_job_id IS NOT NULL OR checkpoint_context IS NOT NULL')).scalar_one() == 0


def test_legacy_retry_and_fresh_run_fail_closed_without_remote_access(legacy_database, crypto):
    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def no_connection(*args, **kwargs):
        pytest.fail('legacy handoff must not open a remote connection')

    async def no_step(_):
        pytest.fail('legacy history must not execute a step')

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=no_connection,
                             steps=[Step(name, no_step) for name, _ in FAILED_STEPS])
    with pytest.raises(ProvisionError, match='failed or cancelled'):
        runner.create_job(1, retry_of_job_id=20)
    with pytest.raises(ProvisionError, match='inputs changed or are unavailable'):
        runner.create_job(1, retry_of_job_id=16)
    with factory() as session:
        handoff = session.get(ProvisionHandoff, 1)
        assert (handoff.status, handoff.origin_job_id, handoff.bootstrap_public_key, handoff.harden_opt_in) == ('manual_action', None, None, None)
        assert session.get(ProvisionCleanupIntent, 1) is None
        assert session.get(ProvisionJob, 20).retry_of_job_id is None
    fresh = runner.create_job(1)
    asyncio.run(runner.run_job(fresh))
    with factory() as session:
        job = session.get(ProvisionJob, fresh)
        assert job.state == 'failed'
        assert 'manual handoff requires reconciliation' in job.error
        assert session.get(ProvisionHandoff, 1).origin_job_id is None
        assert session.get(ProvisionCleanupIntent, 1) is None


@pytest.mark.asyncio
async def test_legacy_recovery_completes_skipped_setup_without_recreating_user(legacy_database, crypto, monkeypatch):
    import hashlib
    from types import SimpleNamespace

    from wgoctopus_orch import provision, provision_manual_preflight, provision_steps
    from wgoctopus_orch.models import Node
    from wgoctopus_orch.provision import ExecResult

    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as s:
        mark_history_no_effect(s)
        node = s.get(Node, 1)
        node.ssh_user = 'manager'
        node.ssh_private_key_enc = crypto.encrypt('private')
        node.ssh_public_key = 'public'
        node.agent_token_enc = crypto.encrypt('token')
    settings = SimpleNamespace(agent_image='image:latest', agent_delivery_mode='pull',
                               fail2ban_ignoreip=(), ssh_connect_timeout=5)
    image_id = 'sha256:' + 'a' * 64
    calls = []
    class Executor:
        use_sudo = True
        async def run(self, command, **kwargs):
            calls.append(command)
            if command.startswith('. /etc/os-release'):
                return ExecResult(0, 'debian bookworm x86_64', '')
            if command.startswith('docker image inspect'):
                return ExecResult(0, image_id + '\n', '')
            if command.startswith('docker inspect'):
                node = SimpleNamespace(agent_port=18080, kind='exit', mgmt_mode='push', name='legacy')
                ctx = SimpleNamespace(node=node, options={})
                cmd, mounts = provision_steps.agent_command(ctx)
                spec = hashlib.sha256(repr((image_id, image_id, cmd, mounts,
                    hashlib.sha256(b'token').hexdigest())).encode()).hexdigest()
                return ExecResult(0, f'true {spec}\n', '')
            if command.endswith('/token'):
                return ExecResult(0, 'token\n', '')
            if command.startswith('cat /etc/sysctl.d/99-wgoctopus.conf'):
                return ExecResult(0, 'net.ipv4.ip_forward = 1\n', '')
            return ExecResult(0, '', '')
        async def close(self):
            calls.append('closed')

    async def open_pinned(node, settings, cipher, fingerprint):
        assert fingerprint == 'approved'
        calls.append('pinned')
        return Executor()
    async def verify(factory, node_id, executor, snapshot):
        calls.append('verified')
    monkeypatch.setattr(provision, 'open_pinned_management_executor', open_pinned)
    monkeypatch.setattr(provision_manual_preflight, 'verify_manual_handoff', verify)
    runner = ProvisionRunner(factory, crypto, settings)
    job_id = runner.create_job(1, {'legacy_recovery_job_id': 20, 'approved_host_fingerprint': 'approved'})
    await runner.run_job(job_id)
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        assert job.state == 'failed'
        assert 'pending operator reconciliation' in job.error
        handoff = s.get(ProvisionHandoff, 1)
        assert (handoff.status, handoff.origin_job_id, handoff.bootstrap_public_key) == ('manual_action', None, None)
        assert s.get(ProvisionCleanupIntent, 1) is None
        rows = {r.name: r for r in s.query(ProvisionStep).filter_by(job_id=job_id)}
        assert rows['management user'].state == 'skipped'
        assert 'ownership is unproven' in rows['host security'].log
    assert calls[:2] == ['pinned', 'verified']
    assert any(command.startswith('for p in') for command in calls)
    assert any(command.startswith('docker version') for command in calls)
    assert calls[-1] == 'closed'


@pytest.mark.asyncio
async def test_skipped_legacy_packages_fail_closed_when_missing_and_verify_when_ready():
    from types import SimpleNamespace

    from wgoctopus_orch.provision import ExecResult
    from wgoctopus_orch.provision_legacy_recovery import reconcile

    class Executor:
        def __init__(self):
            self.commands = []
            self.installed = False
        async def run(self, command, **kwargs):
            self.commands.append(command)
            if command.startswith('cat /etc/sysctl.d/99-wgoctopus.conf'):
                return ExecResult(0, 'net.ipv4.ip_forward = 1' + chr(10), '')
            if command == 'cat /proc/sys/net/ipv4/ip_forward':
                return ExecResult(0, '1', '')
            if command.startswith('for p in'):
                return ExecResult(0 if self.installed else 1, '', '')
            if 'apt-get install -y -qq curl' in command:
                self.installed = True
            return ExecResult(0, '', '')
    ex = Executor()
    ctx = SimpleNamespace(executor=ex, extra={'distro': 'debian'}, log=lambda msg: None)
    with pytest.raises(ProvisionError, match='base packages'):
        await reconcile(ctx, 'packages', 'skipped')
    assert not ex.installed
    ex.installed = True
    before = len(ex.commands)
    assert await reconcile(ctx, 'packages', 'skipped') == 'skipped'
    assert not any('apt-get' in command or 'tee ' in command for command in ex.commands[before:])


@pytest.mark.asyncio
async def test_legacy_packages_reject_conflicting_sysctl_before_mutation():
    from types import SimpleNamespace

    from wgoctopus_orch.provision import ExecResult
    from wgoctopus_orch.provision_legacy_recovery import reconcile

    class Executor:
        async def run(self, command, **kwargs):
            if command.startswith('for p in '):
                return ExecResult(0, '', '')
            assert command == 'cat /etc/sysctl.d/99-wgoctopus.conf'
            return ExecResult(0, 'operator configuration', '')
    ctx = SimpleNamespace(executor=Executor(), extra={'distro': 'debian'})
    with pytest.raises(ProvisionError, match='IP forwarding configuration'):
        await reconcile(ctx, 'packages', 'skipped')


@pytest.mark.asyncio
async def test_missing_token_is_not_installed_and_conflict_is_never_overwritten():
    from types import SimpleNamespace

    from wgoctopus_orch.provision import ExecResult
    from wgoctopus_orch.provision_legacy_recovery import reconcile

    class Executor:
        def __init__(self):
            self.token = None
            self.writes = 0
        async def run(self, command, **kwargs):
            if command == 'cat /etc/wgoctopus/token':
                return ExecResult(0, self.token, '') if self.token is not None else ExecResult(1, '', '')
            if 'set -C' in command:
                self.token = kwargs['stdin'].decode()
                self.writes += 1
            return ExecResult(0, '', '')

    executor = Executor()
    ctx = SimpleNamespace(executor=executor, token='secret', log=lambda message: None)
    with pytest.raises(ProvisionError, match='cannot verify agent token'):
        await reconcile(ctx, 'agent token', None)
    assert executor.writes == 0
    executor.token = 'secret\n'
    assert await reconcile(ctx, 'agent token', None) == 'skipped'
    executor.token = 'other\n'
    with pytest.raises(ProvisionError, match='conflicting agent token'):
        await reconcile(ctx, 'agent token', 'failed')
    assert executor.writes == 0


@pytest.mark.asyncio
async def test_missing_container_is_not_started_or_removed():
    from types import SimpleNamespace

    from wgoctopus_orch.provision import ExecResult
    from wgoctopus_orch.provision_legacy_recovery import reconcile

    class Executor:
        def __init__(self):
            self.commands = []
            self.exists = False
        async def run(self, command, **kwargs):
            self.commands.append(command)
            if command.startswith('docker inspect'):
                return ExecResult(0, 'true wrong-spec\n', '') if self.exists else ExecResult(1, '', '')
            if command.startswith('docker run'):
                self.exists = True
            return ExecResult(0, '', '')

    executor = Executor()
    node = SimpleNamespace(agent_port=18080, kind='exit', mgmt_mode='push', name='n')
    ctx = SimpleNamespace(executor=executor, node=node, options={}, token='token',
                          extra={'image_id': 'sha256:' + 'a' * 64}, log=lambda message: None)
    with pytest.raises(ProvisionError, match='cannot verify running agent container'):
        await reconcile(ctx, 'agent container', None)
    executor.exists = True
    with pytest.raises(ProvisionError, match='conflicting agent container'):
        await reconcile(ctx, 'agent container', None)
    assert sum(command.startswith('docker run') for command in executor.commands) == 0
    assert not any('docker rm' in command for command in executor.commands)


def test_selected_failed_legacy_journal_is_not_linked_to_other_job(legacy_database):
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence
    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        mark_history_no_effect(session)
        job = ProvisionJob(node_id=1, state='queued', options={'legacy_recovery_job_id': 20})
        session.add(job)
        session.flush()
        evidence = recovery_evidence(session, job, list(LEGACY_STEPS))
        assert evidence[-1][1:3] == ('host security', 'skipped')
        assert session.get(ProvisionHandoff, 1).origin_job_id is None
        assert session.get(ProvisionJob, 20).retry_of_job_id is None


@pytest.mark.asyncio
async def test_missing_image_is_not_loaded_and_existing_image_is_verified(monkeypatch):
    from types import SimpleNamespace

    from wgoctopus_orch import provision_steps
    from wgoctopus_orch.provision import ExecResult
    from wgoctopus_orch.provision_legacy_recovery import reconcile

    image_id = 'sha256:' + 'b' * 64
    class Executor:
        present = False
        async def run(self, command, **kwargs):
            if command.startswith('docker image inspect'):
                if 'Labels' in command:
                    return ExecResult(0, '', '')
                return ExecResult(0, image_id + '\n', '') if self.present else ExecResult(1, '', '')
            return ExecResult(0, '', '')
    executor = Executor()
    loads = []
    async def load(ctx):
        loads.append(1)
        executor.present = True
        ctx.extra.update(image='image', image_id=image_id, agent_image_id=image_id, agent_version=image_id)
    monkeypatch.setattr(provision_steps, 'image', load)
    ctx = SimpleNamespace(executor=executor, extra={}, options={},
                          settings=SimpleNamespace(agent_image='image'), log=lambda message: None)
    with pytest.raises(ProvisionError, match='cannot verify agent image'):
        await reconcile(ctx, 'agent image', None)
    assert loads == []
    executor.present = True
    assert await reconcile(ctx, 'agent image', None) == 'skipped'
    assert ctx.extra['image_id'] == image_id
    assert loads == []


@pytest.mark.asyncio
async def test_fail2ban_missing_config_is_not_created_and_conflict_rejected():
    from types import SimpleNamespace

    from wgoctopus_orch.provision import ExecResult
    from wgoctopus_orch.provision_legacy_recovery import reconcile

    class Executor:
        config = None
        writes = 0
        async def run(self, command, **kwargs):
            if command == 'cat /etc/fail2ban/jail.d/wgoctopus.conf':
                return ExecResult(0, self.config, '') if self.config is not None else ExecResult(1, '', '')
            if 'set -C' in command:
                self.config = kwargs['stdin'].decode()
                self.writes += 1
            return ExecResult(0, '', '')
    executor = Executor()
    ctx = SimpleNamespace(executor=executor, options={'harden': True}, extra={'distro': 'debian'},
                          settings=SimpleNamespace(fail2ban_ignoreip=()), log=lambda message: None)
    with pytest.raises(ProvisionError, match='cannot verify fail2ban configuration'):
        await reconcile(ctx, 'fail2ban', None)
    assert executor.writes == 0
    from wgoctopus_orch.provision_steps import fail2ban_jail
    executor.config = fail2ban_jail(())
    assert await reconcile(ctx, 'fail2ban', None) == 'skipped'
    executor.config = 'operator configuration'
    with pytest.raises(ProvisionError, match='conflicting fail2ban'):
        await reconcile(ctx, 'fail2ban', None)
    assert executor.writes == 0


def test_node6_job16_recovery_rejects_newer_unrelated_job_without_connecting(legacy_database, crypto):
    # The recorded node6 history includes a later job; never silently treat 16 as latest.
    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def no_connection(*args, **kwargs):
        pytest.fail('stale legacy evidence must not connect')

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=no_connection)
    job_id = runner.create_job(1, {'legacy_recovery_job_id': 16, 'approved_host_fingerprint': 'approved'})
    asyncio.run(runner.run_job(job_id))
    with factory() as session:
        job = session.get(ProvisionJob, job_id)
        assert job.state == 'failed'
        assert 'newer unrelated activity' in job.error
        assert session.get(ProvisionHandoff, 1).status == 'manual_action'
        assert session.get(ProvisionCleanupIntent, 1) is None
        assert session.get(ProvisionJob, 20).state == 'succeeded'


from test_provision_cleanup_runner import run, setup  # noqa: F401


def test_fault_before_key_removal_retains_access_and_retry(setup, monkeypatch):  # noqa: F811
    from wgoctopus_orch.provision_cleanup_remote import SshCleanupClient

    factory, runner, ssh, node_id = setup
    original_image = ssh.image
    original_apply = SshCleanupClient.apply
    failures = []

    async def fail_before_apply(client, plan):
        failures.append(True)
        raise ConnectionError('injected failure before key removal')

    monkeypatch.setattr(SshCleanupClient, 'apply', fail_before_apply)
    first = run(runner, node_id, True)
    with factory() as session:
        assert session.get(ProvisionJob, first).state == 'failed'
    assert failures
    assert ssh.image == original_image
    assert ssh.applies == 0
    account_creations = sum(cmd.startswith('python3 -c ') for cmd in ssh.commands)
    verifications = ssh.verifications
    monkeypatch.setattr(SshCleanupClient, 'apply', original_apply)
    retry = run(runner, node_id, True, retry_of_job_id=first)
    with factory() as session:
        assert session.get(ProvisionJob, retry).state == 'succeeded', session.get(ProvisionJob, retry).error
        assert session.get(ProvisionHandoff, node_id).status == 'completed'
    assert ssh.image == b''
    assert ssh.applies == 1
    assert ssh.verifications > verifications
    assert sum(cmd.startswith('python3 -c ') for cmd in ssh.commands) == account_creations


def test_fault_after_key_removal_before_commit_does_not_repeat_removal(setup):  # noqa: F811
    from sqlalchemy import event
    from sqlalchemy.orm import Session

    factory, runner, ssh, node_id = setup
    failures = []

    def fail_commit(session):
        if not failures and any(isinstance(row, ProvisionHandoff) and row.status == 'completed'
                                for row in session.dirty):
            assert ssh.applies == 1
            failures.append(True)
            raise RuntimeError('injected failure before completion commit')

    event.listen(Session, 'before_commit', fail_commit)
    try:
        first = run(runner, node_id, True)
    finally:
        event.remove(Session, 'before_commit', fail_commit)
    with factory() as session:
        assert session.get(ProvisionJob, first).state == 'failed'
        assert session.get(ProvisionHandoff, node_id).status != 'completed'
        intent_key = session.get(ProvisionCleanupIntent, node_id).intent_key
    assert failures == [True]
    assert ssh.image == b''
    verifications = ssh.verifications
    account_creations = sum(cmd.startswith('python3 -c ') for cmd in ssh.commands)
    retry = run(runner, node_id, True, retry_of_job_id=first)
    with factory() as session:
        assert session.get(ProvisionJob, retry).state == 'succeeded', session.get(ProvisionJob, retry).error
        assert session.get(ProvisionHandoff, node_id).status == 'completed'
        assert session.get(ProvisionCleanupIntent, node_id).intent_key == intent_key
    assert ssh.image == b''
    assert ssh.applies == 1
    assert ssh.verifications > verifications
    assert sum(cmd.startswith('python3 -c ') for cmd in ssh.commands) == account_creations

def test_legacy_recovery_allows_only_proven_no_effect_newer_jobs(legacy_database):
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence

    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        mark_history_no_effect(session)
        source = session.get(ProvisionJob, 20)
        source.options = {'approved_host_fingerprint': 'old', 'harden': True}
        newer = ProvisionJob(node_id=1, state='failed', options={}, preflight_no_effect=True)
        recovery = ProvisionJob(node_id=1, state='queued', options={
            'legacy_recovery_job_id': 20, 'approved_host_fingerprint': 'new', 'harden': True})
        session.add_all([newer, recovery])
        session.flush()
        assert recovery_evidence(session, recovery, sorted(LEGACY_STEPS))
        newer.preflight_no_effect = None
        session.flush()
        with pytest.raises(ProvisionError, match='newer unrelated activity'):
            recovery_evidence(session, recovery, sorted(LEGACY_STEPS))
        newer.preflight_no_effect = True
        newer.state = 'running'
        session.flush()
        with pytest.raises(ProvisionError, match='newer unrelated activity'):
            recovery_evidence(session, recovery, sorted(LEGACY_STEPS))


@pytest.mark.parametrize('states', [
    ['ok', 'running', 'pending'],
    ['ok', 'running', 'running'],
    ['failed', 'running', 'pending'],
    ['ok', 'running', 'ok'],
])
def test_interrupted_legacy_mutation_is_refused_even_with_consistent_journal(legacy_database, states):
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence

    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        session.get(ProvisionJob, 20).state = 'failed'
        rows = session.query(ProvisionStep).filter_by(job_id=20).order_by(ProvisionStep.seq).all()
        for row in rows[3:]:
            session.delete(row)
        for row, state in zip(rows, states):
            row.state = state
        recovery = ProvisionJob(node_id=1, state='queued', options={'legacy_recovery_job_id': 20})
        session.add(recovery)
        session.flush()
        # Even a structurally valid journal cannot prove that the remote command stopped.
        with pytest.raises(ProvisionError, match='automated legacy recovery is unsupported'):
            recovery_evidence(session, recovery, sorted(LEGACY_STEPS))


@pytest.mark.parametrize('state', ['failed', 'cancelled'])
def test_recovery_refuses_uncertain_prior_mutation(legacy_database, state):
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence

    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        previous = ProvisionJob(node_id=1, state=state, run_kind='legacy_recovery',
                                options={'legacy_recovery_job_id': 20})
        session.add(previous)
        session.flush()
        session.add(ProvisionStep(job_id=previous.id, seq=0, name='agent token', state='failed'))
        job = ProvisionJob(node_id=1, state='queued', options={'legacy_recovery_job_id': 20})
        session.add(job)
        session.flush()
        with pytest.raises(ProvisionError, match='newer unrelated activity'):
            recovery_evidence(session, job, sorted(LEGACY_STEPS))


@pytest.mark.asyncio
@pytest.mark.parametrize('conflict', ['token', 'container'])
@pytest.mark.parametrize('packages_missing', [False, True])
async def test_recovery_conflicts_never_follow_package_mutation(legacy_database, crypto, monkeypatch, conflict, packages_missing):
    from types import SimpleNamespace

    from wgoctopus_orch import provision, provision_manual_preflight
    from wgoctopus_orch.models import Node
    from wgoctopus_orch.provision import ExecResult

    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        mark_history_no_effect(session)
        node = session.get(Node, 1)
        node.ssh_user = 'manager'
        node.ssh_private_key_enc = crypto.encrypt('private')
        node.ssh_public_key = 'public'
        node.agent_token_enc = crypto.encrypt('token')
    settings = SimpleNamespace(agent_image='image:latest', agent_delivery_mode='pull',
                               fail2ban_ignoreip=(), ssh_connect_timeout=5)
    commands = []
    image_id = 'sha256:' + 'a' * 64

    class Executor:
        use_sudo = True

        async def run(self, command, **kwargs):
            commands.append(command)
            if command.startswith('. /etc/os-release'):
                return ExecResult(0, 'debian bookworm x86_64', '')
            if command.startswith('for p in'):
                return ExecResult(1 if packages_missing else 0, '', '')
            if command.startswith('cat /etc/sysctl.d'):
                return ExecResult(0, 'net.ipv4.ip_forward = 1\n', '')
            if command.endswith('/token'):
                return ExecResult(0, 'wrong\n' if conflict == 'token' else 'token\n', '')
            if command.startswith('docker image inspect'):
                return ExecResult(0, image_id + '\n', '')
            if command.startswith('docker inspect'):
                return ExecResult(0, 'true conflicting-spec\n', '')
            return ExecResult(0, '', '')

        async def close(self):
            pass

    async def open_pinned(*args):
        return Executor()

    async def verify(*args):
        pass

    monkeypatch.setattr(provision, 'open_pinned_management_executor', open_pinned)
    monkeypatch.setattr(provision_manual_preflight, 'verify_manual_handoff', verify)
    runner = ProvisionRunner(factory, crypto, settings)
    job_id = runner.create_job(1, {'legacy_recovery_job_id': 20, 'approved_host_fingerprint': 'approved'})
    await runner.run_job(job_id)
    with factory() as session:
        job = session.get(ProvisionJob, job_id)
        assert job.state == 'failed'
        expected = 'base packages' if packages_missing else f'conflicting agent {conflict}'
        assert expected in job.error
        assert job.preflight_no_effect is True
    assert any(command.startswith('for p in') for command in commands)
    assert not any(word in command for command in commands
                   for word in ('apt-get', 'docker run', 'sysctl -q -w', 'cat >', 'install -d'))


@pytest.mark.parametrize('step', ['packages', 'node key', 'agent container', 'host security', 'addresses'])
@pytest.mark.parametrize('state', ['running', 'failed'])
def test_cancelled_source_with_uncertain_command_never_opens_recovery(legacy_database, step, state):
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence

    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        source = session.get(ProvisionJob, 20)
        source.state = 'cancelled'
        session.add(ProvisionStep(job_id=20, seq=100, name=step, state=state))
        recovery = ProvisionJob(node_id=1, state='queued', options={'legacy_recovery_job_id': 20})
        session.add(recovery)
        session.flush()
        with pytest.raises(ProvisionError, match='automated legacy recovery is unsupported'):
            recovery_evidence(session, recovery, sorted(LEGACY_STEPS))


@pytest.mark.parametrize('state', ['running', 'failed'])
def test_older_uncertain_mutation_blocks_recovery_before_ssh(legacy_database, crypto, state):
    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        session.query(ProvisionStep).filter_by(job_id=16, name='host security').one().state = state

    def no_connection(*args, **kwargs):
        pytest.fail('uncertain older mutation must prevent SSH')

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=no_connection)
    job_id = runner.create_job(1, {'legacy_recovery_job_id': 20,
                                   'approved_host_fingerprint': 'approved'})
    asyncio.run(runner.run_job(job_id))
    with factory() as session:
        job = session.get(ProvisionJob, job_id)
        assert job.state == 'failed'
        assert 'automated legacy recovery is unsupported' in job.error
        assert 'no remote completion proof' in job.error
        assert job.preflight_no_effect is True
        assert session.get(ProvisionHandoff, 1).status == 'manual_action'
        assert session.get(ProvisionCleanupIntent, 1) is None
