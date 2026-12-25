"""The real recovery entry point must not trust a legacy success journal."""
import asyncio
import hashlib
from types import SimpleNamespace

import pytest
from sqlalchemy.orm import sessionmaker
from test_issue14_legacy_upgrade import legacy_database  # noqa: F401

from wgoctopus_orch.models import (
    Node,
    ProvisionCleanupIntent,
    ProvisionHandoff,
    ProvisionJob,
    ProvisionStep,
)
from wgoctopus_orch.provision import ExecResult, ProvisionRunner


@pytest.mark.parametrize('state', ['ok', 'failed', 'running'])
def test_legacy_mutation_without_remote_proof_never_connects(legacy_database, crypto, state):  # noqa: F811
    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        session.query(ProvisionStep).filter_by(job_id=16, name='host security').one().state = state

    def no_connection(*args, **kwargs):
        pytest.fail('unproven old mutation must not open SSH')

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=no_connection)
    job_id = runner.create_job(1, {'legacy_recovery_job_id': 20,
                                   'approved_host_fingerprint': 'approved'})
    asyncio.run(runner.run_job(job_id))
    with factory() as session:
        job = session.get(ProvisionJob, job_id)
        assert job.state == 'failed'
        assert 'automated legacy recovery is unsupported' in job.error
        assert 'no remote completion proof' in job.error
        assert 'no retry or VPN changes were made' in job.error
        assert job.preflight_no_effect is True
        assert session.get(ProvisionHandoff, 1).status == 'manual_action'
        assert session.get(ProvisionCleanupIntent, 1) is None


@pytest.mark.parametrize('state, no_effect, blocked', [
    ('failed', True, False),
    ('cancelled', True, False),
    ('running', True, True),
    ('succeeded', True, True),
    ('failed', None, True),
])
def test_newer_activity_requires_terminal_proven_no_effect(
    legacy_database, state, no_effect, blocked,  # noqa: F811
):
    from wgoctopus_orch.provision import ProvisionError
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence

    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        for job_id in (16, 20):
            job = session.get(ProvisionJob, job_id)
            job.state = 'failed'
            job.preflight_no_effect = True
            for step in session.query(ProvisionStep).filter_by(job_id=job_id):
                if step.name not in ('detect', 'health check'):
                    step.state = 'skipped'
        newer = ProvisionJob(node_id=1, state=state, preflight_no_effect=no_effect, options={})
        session.add(newer)
        session.flush()
        recovery = ProvisionJob(node_id=1, state='queued', options={'legacy_recovery_job_id': 20})
        session.add(recovery)
        session.flush()
        if blocked:
            with pytest.raises(ProvisionError, match='newer unrelated activity'):
                recovery_evidence(session, recovery, sorted(LEGACY_STEPS))
        else:
            assert recovery_evidence(session, recovery, sorted(LEGACY_STEPS))


def test_evidence_is_bound_to_node_credentials_and_history(legacy_database):
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence

    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        for job_id in (16, 20):
            job = session.get(ProvisionJob, job_id)
            job.state = 'failed'
            job.preflight_no_effect = True
            for step in session.query(ProvisionStep).filter_by(job_id=job_id):
                if step.name not in ('detect', 'health check'):
                    step.state = 'skipped'
        recovery = ProvisionJob(
            node_id=1, state='queued', options={'legacy_recovery_job_id': 20})
        session.add(recovery)
        session.flush()
        original = recovery_evidence(session, recovery, sorted(LEGACY_STEPS))
        # A credential replacement must invalidate the runner's evidence snapshot,
        # even if the historical journal itself did not change.
        session.get(Node, 1).ssh_password_enc = 'changed'
        assert recovery_evidence(session, recovery, sorted(LEGACY_STEPS)) != original
        # Changed history must also invalidate the original evidence snapshot.
        original = recovery_evidence(session, recovery, sorted(LEGACY_STEPS))
        row = session.query(ProvisionStep).filter_by(job_id=20, name='detect').one()
        row.log = 'tampered after validation'
        assert recovery_evidence(session, recovery, sorted(LEGACY_STEPS)) != original


def test_recovery_evidence_refreshes_between_sessions(legacy_database):
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence
    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as writer:
        for job_id in (16, 20):
            job = writer.get(ProvisionJob, job_id)
            job.state = 'failed'
            job.preflight_no_effect = True
            for step in writer.query(ProvisionStep).filter_by(job_id=job_id):
                if step.name not in ('detect', 'health check'):
                    step.state = 'skipped'
        recovery = ProvisionJob(node_id=1, state='queued',
                                options={'legacy_recovery_job_id': 20})
        writer.add(recovery)
        writer.flush()
        recovery_id = recovery.id
    with factory() as stale:
        stale_job = stale.get(ProvisionJob, recovery_id)
        before = recovery_evidence(stale, stale_job, sorted(LEGACY_STEPS))
        with factory.begin() as writer:
            row = writer.query(ProvisionStep).filter_by(job_id=20, name='detect').one()
            row.log = 'changed from other session'
        assert recovery_evidence(stale, stale_job, sorted(LEGACY_STEPS)) != before
        # A newly inserted active job is visible to the refreshed evidence read
        # and blocks legacy recovery rather than being ignored as stale history.
        with factory.begin() as writer:
            writer.add(ProvisionJob(node_id=1, state='running', options={}))
        from wgoctopus_orch.provision import ProvisionError
        with pytest.raises(ProvisionError, match='newer unrelated activity'):
            recovery_evidence(stale, stale_job, sorted(LEGACY_STEPS))


@pytest.mark.parametrize('state', ['failed', 'cancelled', 'succeeded', 'paused'])
def test_recovery_evidence_rejects_non_active_recovery_job_state(legacy_database, state):
    from wgoctopus_orch.provision import ProvisionError
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence
    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        for job_id in (16, 20):
            old = session.get(ProvisionJob, job_id)
            old.state, old.preflight_no_effect = 'failed', True
            for row in session.query(ProvisionStep).filter_by(job_id=job_id):
                if row.name not in ('detect', 'health check'):
                    row.state = 'skipped'
        recovery = ProvisionJob(node_id=1, state=state,
                                options={'legacy_recovery_job_id': 20})
        session.add(recovery)
        session.flush()
        with pytest.raises(ProvisionError, match='not queued or running'):
            recovery_evidence(session, recovery, sorted(LEGACY_STEPS))



def test_forged_recovery_option_does_not_exempt_failed_mutating_step(legacy_database):
    from wgoctopus_orch.provision import ProvisionError
    from wgoctopus_orch.provision_legacy_recovery import LEGACY_STEPS, recovery_evidence
    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        for job_id in (16, 20):
            old = session.get(ProvisionJob, job_id)
            old.state, old.preflight_no_effect = 'failed', True
            for row in session.query(ProvisionStep).filter_by(job_id=job_id):
                if row.name not in ('detect', 'health check'):
                    row.state = 'skipped'
        failed = ProvisionJob(
            node_id=1, state='failed', preflight_no_effect=True,
            options={'legacy_recovery_job_id': 20})
        session.add(failed)
        session.flush()
        session.add(ProvisionStep(
            job_id=failed.id, seq=0, name='packages', state='failed'))
        retry = ProvisionJob(
            node_id=1, state='queued', options={'legacy_recovery_job_id': 20})
        session.add(retry)
        session.flush()
        with pytest.raises(ProvisionError, match='no-effect evidence conflicts'):
            recovery_evidence(session, retry, sorted(LEGACY_STEPS))


@pytest.mark.parametrize('job_id', [16, 20])
@pytest.mark.parametrize('evidence', [
    'ok', 'running', 'failed', 'mutation_intent', 'mutation_context', 'mutation_result', 'key_intent', 'empty_key_intent',
])
def test_contradictory_no_effect_history_fails_before_ssh(
    legacy_database, crypto, job_id, evidence,  # noqa: F811
):
    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        for old_id in (16, 20):
            job = session.get(ProvisionJob, old_id)
            job.state = 'failed'
            job.preflight_no_effect = True
            for step in session.query(ProvisionStep).filter_by(job_id=old_id):
                if step.name not in ('detect', 'health check'):
                    step.state = 'skipped'
        row = session.query(ProvisionStep).filter_by(job_id=job_id, name='packages').one()
        if evidence == 'mutation_intent':
            row.outputs = {'legacy_mutation_intent': 'install_base_packages'}
        elif evidence == 'mutation_context':
            row.outputs = {'legacy_mutation_context': 'orphaned'}
        elif evidence == 'mutation_result':
            row.outputs = {'legacy_mutation_result': {'status': 'remote_success'}}
        elif evidence == 'key_intent':
            row.outputs = {'legacy_key_intent': {'public_key': 'test'}}
        elif evidence == 'empty_key_intent':
            row.outputs = {'legacy_key_intent': {}}
        else:
            row.state = evidence

    def no_connection(*args, **kwargs):
        pytest.fail('contradictory no-effect history must not open SSH')

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=no_connection)
    job_id = runner.create_job(1, {'legacy_recovery_job_id': 20,
                                   'approved_host_fingerprint': 'approved'})
    asyncio.run(runner.run_job(job_id))
    with factory() as session:
        job = session.get(ProvisionJob, job_id)
        assert job.state == 'failed'
        assert 'no-effect evidence conflicts' in job.error
        assert job.preflight_no_effect is True
        assert session.get(ProvisionHandoff, 1).status == 'manual_action'
        assert session.get(ProvisionCleanupIntent, 1) is None


@pytest.mark.asyncio
@pytest.mark.parametrize('journal_case', ['none', 'valid', 'invalid', 'missing_result'])
async def test_read_only_reconciliation_remains_pending_operator_reconciliation(
    legacy_database, crypto, monkeypatch, journal_case,  # noqa: F811
):
    from wgoctopus_orch import provision, provision_legacy_recovery, provision_manual_preflight, provision_steps
    from wgoctopus_orch.models import Node

    _, engine = legacy_database
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as session:
        for old_id in (16, 20):
            job = session.get(ProvisionJob, old_id)
            job.state = 'failed'
            job.preflight_no_effect = True
            for step in session.query(ProvisionStep).filter_by(job_id=old_id):
                if step.name not in ('detect', 'health check'):
                    step.state = 'skipped'
        node = session.get(Node, 1)
        node.ssh_user = 'manager'
        node.ssh_private_key_enc = crypto.encrypt('private')
        node.ssh_public_key = 'public'
        node.agent_token_enc = crypto.encrypt('token')

    settings = SimpleNamespace(agent_image='image:latest', agent_delivery_mode='pull',
                               fail2ban_ignoreip=(), ssh_connect_timeout=5)
    image_id = 'sha256:' + 'a' * 64
    commands = []

    class ReadOnlyExecutor:
        use_sudo = True

        async def run(self, command, **kwargs):
            commands.append(command)
            if command == 'true':
                return ExecResult(0, '', '')
            if command.startswith('. /etc/os-release'):
                return ExecResult(0, 'debian bookworm x86_64', '')
            if command.startswith('for p in '):
                return ExecResult(0, '', '')
            if command == 'cat /etc/sysctl.d/99-wgoctopus.conf':
                return ExecResult(0, 'net.ipv4.ip_forward = 1\n', '')
            if command == 'test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1':
                return ExecResult(0, '', '')
            if command.startswith('docker version '):
                return ExecResult(0, 'test-version\n', '')
            if command == 'curl -fsS -m 3 http://127.0.0.1:18080/healthz':
                return ExecResult(0, 'healthy\n', '')
            if command == f'cat {provision_steps.AGENT_DIR}/token':
                return ExecResult(0, 'token\n', '')
            if command.startswith('docker image inspect'):
                return ExecResult(0, image_id + '\n', '')
            if command.startswith('docker inspect'):
                node = SimpleNamespace(agent_port=18080, kind='exit', mgmt_mode='push', name='legacy')
                cmd, mounts = provision_steps.agent_command(SimpleNamespace(node=node, options={}))
                spec = hashlib.sha256(repr((image_id, image_id, cmd, mounts,
                    hashlib.sha256(b'token').hexdigest())).encode()).hexdigest()
                return ExecResult(0, f'true {spec}\n', '')
            pytest.fail(f'unexpected remote command: {command}')

        async def close(self):
            pass

    async def open_pinned(node, settings, cipher, fingerprint):
        assert fingerprint == 'approved'
        return ReadOnlyExecutor()

    async def verify(*args):
        pass

    monkeypatch.setattr(provision, 'open_pinned_management_executor', open_pinned)
    monkeypatch.setattr(provision_manual_preflight, 'verify_manual_handoff', verify)
    original_reconcile = provision_legacy_recovery.reconcile

    async def reconcile_with_journal(ctx, name, historical_state):
        outcome = await original_reconcile(ctx, name, historical_state)
        if name == 'packages' and journal_case != 'none':
            with factory.begin() as session:
                row = session.query(ProvisionStep).filter_by(
                    job_id=ctx.legacy_mutation_job_id, name=name).one()
                job = session.get(ProvisionJob, ctx.legacy_mutation_job_id)
                row.outputs = {
                    'legacy_mutation_intent': 'install_base_packages',
                    'legacy_mutation_context': job.checkpoint_context,
                }
                if journal_case != 'missing_result':
                    row.outputs = {**row.outputs, 'legacy_mutation_result': {
                        'operation': 'install_base_packages',
                        'status': 'remote_success' if journal_case == 'valid' else 'conflict',
                    }}
            return 'ok'
        return outcome

    monkeypatch.setattr(provision_legacy_recovery, 'reconcile', reconcile_with_journal)
    runner = ProvisionRunner(factory, crypto, settings)
    job_id = runner.create_job(1, {'legacy_recovery_job_id': 20, 'approved_host_fingerprint': 'approved'})
    await runner.run_job(job_id)
    with factory() as session:
        job = session.get(ProvisionJob, job_id)
        # Evidence can change after the last read on supported databases.
        # Even a complete read-only pass therefore must not claim success.
        assert job.state == 'failed'
        assert ('legacy mutation journal changed' if journal_case in ('invalid', 'missing_result')
                else 'pending operator reconciliation') in job.error
        assert session.get(ProvisionHandoff, 1).status == 'manual_action'
        assert session.get(ProvisionCleanupIntent, 1) is None
        assert session.get(ProvisionJob, 20).retry_of_job_id is None
        assert session.query(ProvisionStep).filter_by(job_id=job_id, state='failed').count() == 0
        if journal_case != 'none':
            row = session.query(ProvisionStep).filter_by(job_id=job_id, name='packages').one()
            assert row.outputs['legacy_mutation_intent'] == 'install_base_packages'
            assert row.outputs['legacy_mutation_context'] == job.checkpoint_context
            if journal_case == 'missing_result':
                assert 'legacy_mutation_result' not in row.outputs
            else:
                assert row.outputs['legacy_mutation_result']['status'] == (
                    'remote_success' if journal_case == 'valid' else 'conflict')
            assert row.state == ('ok' if journal_case == 'valid' else 'running')
    assert any(command.startswith('for p in ') for command in commands)
    if journal_case in ('none', 'valid'):
        assert any(command.startswith('docker inspect') for command in commands)
        assert 'curl -fsS -m 3 http://127.0.0.1:18080/healthz' in commands
