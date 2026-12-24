from types import SimpleNamespace

import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import provision_legacy_plan as planner
from wgoctopus_orch.models import Node, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ProvisionError, ProvisionRunner
from wgoctopus_orch.provision_legacy_key_intent import create_intended_key
from wgoctopus_orch.provision_legacy_mutation import (
    ambiguous_legacy_mutation,
    complete_legacy_mutation,
    reserve_legacy_mutation,
)


@pytest.fixture
def mutation(session):
    node = Node(name='legacy-mutation', ssh_host='host', ssh_user='root',
                mgmt_mode='push', agent_token_enc='token')
    session.add(node)
    session.flush()
    node_id = node.id
    job = ProvisionJob(node_id=node_id, state='running', run_kind='legacy_recovery',
                       options={'legacy_recovery_job_id': 1}, checkpoint_context='context')
    session.add(job)
    session.flush()
    job_id = job.id
    session.add(ProvisionStep(job_id=job_id, seq=0, name='packages', state='running'))
    session.commit()
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    ctx = SimpleNamespace(node=SimpleNamespace(id=node_id), session_factory=factory,
                          legacy_mutation_job_id=job_id, options={'legacy_recovery_job_id': 1})
    return ctx, factory


def test_reservation_is_durable_and_serializes(mutation):
    ctx, factory = mutation
    reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert ambiguous_legacy_mutation(db, ctx.node.id)
        assert db.get(ProvisionJob, ctx.legacy_mutation_job_id).preflight_no_effect is False
        assert db.query(ProvisionStep).one().outputs == {'legacy_mutation_intent': 'install_base_packages', 'legacy_mutation_context': 'context'}
    with pytest.raises(ProvisionError, match='ambiguous'):
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert ambiguous_legacy_mutation(db, ctx.node.id)
        assert db.query(ProvisionStep).one().outputs == {
            'legacy_mutation_intent': 'install_base_packages',
            'legacy_mutation_context': 'context',
            'legacy_mutation_result': {
                'operation': 'install_base_packages', 'status': 'remote_success',
            },
        }
        assert db.get(ProvisionJob, ctx.legacy_mutation_job_id).preflight_no_effect is False
    with pytest.raises(ProvisionError, match='ambiguous'):
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')


@pytest.mark.asyncio
async def test_key_ssh_response_loss_retains_intent(mutation):
    ctx, factory = mutation
    with factory.begin() as db:
        db.query(ProvisionStep).one().name = 'node key'

    class LostResponse:
        async def run(self, command, **kwargs):
            with factory() as db:
                assert ambiguous_legacy_mutation(db, ctx.node.id)
                assert db.get(ProvisionJob, ctx.legacy_mutation_job_id).preflight_no_effect is False
            raise ConnectionError('response lost')

    ctx.executor = LostResponse()
    with pytest.raises(ProvisionError, match='interrupted'):
        await create_intended_key(ctx, 'a' * 64)
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs == {'legacy_mutation_intent': 'create_node_key', 'legacy_mutation_context': 'context'}
    with pytest.raises(ProvisionError, match='ambiguous'):
        await create_intended_key(ctx, 'a' * 64)


@pytest.mark.asyncio
async def test_package_lost_response_retains_reservation(mutation, monkeypatch):
    ctx, factory = mutation
    plan = planner.LegacyRecoveryPlan(missing_packages=('curl',))

    async def inspect(_ctx, _states):
        return plan

    class LostResponse:
        async def run(self, command, **kwargs):
            with factory() as db:
                assert ambiguous_legacy_mutation(db, ctx.node.id)
            raise ConnectionError('response lost')

    monkeypatch.setattr(planner, 'plan_recovery', inspect)
    ctx.executor = LostResponse()
    with pytest.raises(ConnectionError, match='response lost'):
        await planner.apply_recovery(ctx, {}, plan)
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs == {'legacy_mutation_intent': 'install_base_packages', 'legacy_mutation_context': 'context'}


@pytest.mark.asyncio
async def test_failed_reservation_never_executes_ssh(mutation):
    ctx, factory = mutation
    with factory.begin() as db:
        db.add(ProvisionJob(node_id=ctx.node.id, state='queued', run_kind='fresh', options={}))

    class Executor:
        async def run(self, command, **kwargs):
            pytest.fail('SSH must not run without an exclusive reservation')

    ctx.executor = Executor()
    with pytest.raises(ProvisionError, match='context changed'):
        await create_intended_key(ctx, 'a' * 64)


def test_reservation_requires_exclusive_active_job(mutation):
    ctx, factory = mutation
    with factory.begin() as db:
        db.add(ProvisionJob(node_id=ctx.node.id, state='queued', run_kind='fresh', options={}))
    with pytest.raises(ProvisionError, match='context changed'):
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert not ambiguous_legacy_mutation(db, ctx.node.id)


@pytest.mark.asyncio
async def test_lost_response_blocks_fresh_retry_and_queued_runner(mutation):
    ctx, factory = mutation
    reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory.begin() as db:
        db.get(ProvisionJob, ctx.legacy_mutation_job_id).state = 'failed'
        queued = ProvisionJob(node_id=ctx.node.id, state='queued', run_kind='fresh', options={})
        db.add(queued)
        db.flush()
        queued_id = queued.id
    runner = ProvisionRunner(factory, None, None)
    await runner.run_job(queued_id)
    with factory() as db:
        assert db.get(ProvisionJob, queued_id).state == 'failed'
        assert 'ambiguous' in db.get(ProvisionJob, queued_id).error
    for kwargs in ({}, {'retry_of_job_id': ctx.legacy_mutation_job_id}):
        with pytest.raises(ProvisionError, match='ambiguous'):
            runner.create_job(ctx.node.id, **kwargs)


def test_legacy_key_intent_is_recognized_even_if_preflight_claims_no_effect(mutation):
    ctx, factory = mutation
    with factory.begin() as db:
        job = db.get(ProvisionJob, ctx.legacy_mutation_job_id)
        job.state, job.preflight_no_effect = 'failed', True
        step = db.query(ProvisionStep).one()
        step.name, step.state = 'node key', 'failed'
        step.outputs = {'legacy_key_intent': 'old'}
    with factory() as db:
        assert ambiguous_legacy_mutation(db, ctx.node.id)


def test_malformed_outputs_block_new_mutation(mutation):
    ctx, factory = mutation
    with factory.begin() as db:
        db.query(ProvisionStep).one().outputs = ['invalid']
    with factory() as db:
        assert ambiguous_legacy_mutation(db, ctx.node.id)
    with pytest.raises(ProvisionError, match='ambiguous'):
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')


def test_completion_rejects_context_change_and_preserves_intent(mutation):
    ctx, factory = mutation
    reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory.begin() as db:
        db.get(ProvisionJob, ctx.legacy_mutation_job_id).options = {'changed': True}
    with pytest.raises(ProvisionError, match='context changed'):
        complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs == {
            'legacy_mutation_intent': 'install_base_packages',
            'legacy_mutation_context': 'context',
        }
        assert ambiguous_legacy_mutation(db, ctx.node.id)


def test_completion_is_idempotent_and_rejects_conflicting_result(mutation):
    ctx, factory = mutation
    reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
    complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory.begin() as db:
        step = db.query(ProvisionStep).one()
        step.outputs = {**step.outputs, 'legacy_mutation_result': {'status': 'conflict'}}
    with pytest.raises(ProvisionError, match='result conflicts'):
        complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert ambiguous_legacy_mutation(db, ctx.node.id)
        assert db.query(ProvisionStep).one().outputs['legacy_mutation_result'] == {'status': 'conflict'}


def test_completion_rejects_competing_job_and_preserves_reservation(mutation):
    ctx, factory = mutation
    reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory.begin() as db:
        db.add(ProvisionJob(node_id=ctx.node.id, state='queued', run_kind='fresh', options={}))
    with pytest.raises(ProvisionError, match='context changed'):
        complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs == {
            'legacy_mutation_intent': 'install_base_packages',
            'legacy_mutation_context': 'context',
        }
        assert ambiguous_legacy_mutation(db, ctx.node.id)


def test_completion_rejects_replaced_checkpoint(mutation):
    ctx, factory = mutation
    reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory.begin() as db:
        db.get(ProvisionJob, ctx.legacy_mutation_job_id).checkpoint_context = 'replacement'
    with pytest.raises(ProvisionError, match='context changed'):
        complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert ambiguous_legacy_mutation(db, ctx.node.id)
        assert db.query(ProvisionStep).one().outputs['legacy_mutation_context'] == 'context'
