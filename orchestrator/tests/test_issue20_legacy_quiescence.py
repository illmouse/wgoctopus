"""The real recovery entry point must not trust a legacy success journal."""
import asyncio

import pytest
from sqlalchemy.orm import sessionmaker
from test_issue14_legacy_upgrade import legacy_database  # noqa: F401

from wgoctopus_orch.models import (
    ProvisionCleanupIntent,
    ProvisionHandoff,
    ProvisionJob,
    ProvisionStep,
)
from wgoctopus_orch.provision import ProvisionRunner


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
        assert 'no remote completion proof' in job.error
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
        session.query(ProvisionStep).filter_by(job_id=16, name='host security').one().state = 'skipped'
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
