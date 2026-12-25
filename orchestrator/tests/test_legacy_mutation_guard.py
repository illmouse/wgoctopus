from types import SimpleNamespace
from uuid import uuid4
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import os

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import provision_legacy_plan as planner
from wgoctopus_orch.models import Base, Node, ProvisionJob, ProvisionStep
from wgoctopus_orch.node_fence import acquire_node_fence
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
    ctx.legacy_mutation_fence = acquire_node_fence(session.get_bind(), str(node_id), str(uuid4()))
    return ctx, factory


def test_missing_or_wrong_fence_rejects_reservation(mutation):
    ctx, factory = mutation
    ctx.legacy_mutation_fence = None
    with pytest.raises(ProvisionError, match='matching node fence'):
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    ctx.legacy_mutation_fence = acquire_node_fence(factory.kw['bind'], 'other-node', str(uuid4()))
    with pytest.raises(ProvisionError, match='matching node fence'):
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs is None


@pytest.mark.asyncio
async def test_key_creation_without_fence_never_calls_ssh(mutation):
    ctx, factory = mutation
    ctx.legacy_mutation_fence = None

    class ForbiddenExecutor:
        async def run(self, command, **kwargs):
            pytest.fail('SSH must not run without a matching fence')

    ctx.executor = ForbiddenExecutor()
    with pytest.raises(ProvisionError, match='matching node fence'):
        await create_intended_key(ctx, 'a' * 64)
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs is None


def test_stale_fence_cannot_reserve_or_complete(mutation):
    ctx, factory = mutation
    reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory.begin() as db:
        db.execute(text("UPDATE node_operation_fence SET expires_at = '2000-01-01' WHERE node_id=:node"),
                   {'node': str(ctx.node.id)})
    acquire_node_fence(factory.kw['bind'], str(ctx.node.id), str(uuid4()))
    with pytest.raises(ProvisionError, match='no longer live'):
        complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with pytest.raises(ProvisionError, match='no longer live'):
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs == {
            'legacy_mutation_intent': 'install_base_packages',
            'legacy_mutation_context': 'context',
        }


@pytest.mark.skipif(not os.getenv('WGOCTOPUS_TEST_POSTGRES_URL'), reason='disposable PostgreSQL URL not configured')
def test_postgres_journal_reservation_and_stale_completion():
    url = os.environ['WGOCTOPUS_TEST_POSTGRES_URL']
    schema = f'legacy_mutation_test_{uuid4().hex}'
    admin = create_engine(url)
    with admin.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_engine(url, connect_args={'options': f'-csearch_path={schema}'})
    try:
        Base.metadata.create_all(engine)
        with engine.begin() as connection:
            connection.execute(text('CREATE TABLE node_operation_fence ('
                                    'node_id VARCHAR(255) PRIMARY KEY, generation BIGINT NOT NULL, '
                                    'owner VARCHAR(36), expires_at TIMESTAMPTZ)'))
        factory = sessionmaker(bind=engine, expire_on_commit=False)
        with factory.begin() as db:
            node = Node(name='legacy-mutation', ssh_host='host', ssh_user='root',
                        mgmt_mode='push', agent_token_enc='token')
            db.add(node)
            db.flush()
            job = ProvisionJob(node_id=node.id, state='running', run_kind='legacy_recovery',
                               options={'legacy_recovery_job_id': 1}, checkpoint_context='context')
            db.add(job)
            db.flush()
            db.add(ProvisionStep(job_id=job.id, seq=0, name='packages', state='running'))
        ctx = SimpleNamespace(node=SimpleNamespace(id=node.id), session_factory=factory,
                              legacy_mutation_job_id=job.id, options=job.options)
        ctx.legacy_mutation_fence = acquire_node_fence(engine, str(node.id), str(uuid4()))
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
        with engine.begin() as connection:
            connection.execute(text("UPDATE node_operation_fence SET expires_at = CURRENT_TIMESTAMP - INTERVAL '1 second'"))
        acquire_node_fence(engine, str(node.id), str(uuid4()))
        with pytest.raises(ProvisionError, match='no longer live'):
            complete_legacy_mutation(ctx, 'packages', 'install_base_packages')
        with factory() as db:
            assert db.query(ProvisionStep).one().outputs == {
                'legacy_mutation_intent': 'install_base_packages',
                'legacy_mutation_context': 'context',
            }
            assert db.get(ProvisionJob, job.id).preflight_no_effect is False
    finally:
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


def test_reservation_rolls_back_all_journal_changes_on_write_failure(mutation):
    ctx, factory = mutation
    with factory.begin() as db:
        db.get(ProvisionJob, ctx.legacy_mutation_job_id).preflight_no_effect = True
        db.execute(text("""
            CREATE TRIGGER reject_legacy_intent BEFORE UPDATE ON provision_steps
            BEGIN SELECT RAISE(ABORT, 'simulated journal failure'); END
        """))

    with pytest.raises(IntegrityError, match='simulated journal failure'):
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')

    with factory.begin() as db:
        assert db.get(ProvisionJob, ctx.legacy_mutation_job_id).preflight_no_effect is True
        assert db.query(ProvisionStep).one().outputs is None
        db.execute(text("DROP TRIGGER reject_legacy_intent"))

    reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert db.get(ProvisionJob, ctx.legacy_mutation_job_id).preflight_no_effect is False
        assert db.query(ProvisionStep).one().outputs == {
            'legacy_mutation_intent': 'install_base_packages',
            'legacy_mutation_context': 'context',
        }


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


def test_concurrent_reservations_commit_only_one_intent(mutation):
    ctx, factory = mutation
    ready = Barrier(2)

    def reserve():
        ready.wait(timeout=10)
        try:
            reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
            return 'reserved'
        except ProvisionError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(reserve) for _ in range(2)]
        outcomes = [future.result(timeout=15) for future in futures]

    assert outcomes.count('reserved') == 1
    assert sum('ambiguous' in outcome for outcome in outcomes) == 1
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs == {
            'legacy_mutation_intent': 'install_base_packages',
            'legacy_mutation_context': 'context',
        }
        assert db.get(ProvisionJob, ctx.legacy_mutation_job_id).preflight_no_effect is False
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
async def test_package_repair_fails_closed_before_reservation_or_ssh(mutation, monkeypatch):
    ctx, factory = mutation
    plan = planner.LegacyRecoveryPlan(missing_packages=('curl',))

    async def inspect(_ctx, _states):
        return plan

    class ForbiddenExecutor:
        async def run(self, command, **kwargs):
            pytest.fail('package repair must not invoke remote mutation')

    monkeypatch.setattr(planner, 'plan_recovery', inspect)
    ctx.executor = ForbiddenExecutor()
    with pytest.raises(ProvisionError, match='remote durable-result protocol'):
        await planner.apply_recovery(ctx, {}, plan)
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs is None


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

@pytest.mark.parametrize('key', ['legacy_mutation_context', 'legacy_mutation_result'])
def test_orphaned_mutation_journal_blocks_new_mutation(mutation, key):
    ctx, factory = mutation
    with factory.begin() as db:
        db.query(ProvisionStep).one().outputs = {key: {}}
    with factory() as db:
        assert ambiguous_legacy_mutation(db, ctx.node.id)
    with pytest.raises(ProvisionError, match='ambiguous'):
        reserve_legacy_mutation(ctx, 'packages', 'install_base_packages')
    with factory() as db:
        assert db.query(ProvisionStep).one().outputs == {key: {}}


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
