"""Fail-closed reservations for legacy recovery remote mutations."""
from sqlalchemy import select

from .models import Node, ProvisionJob, ProvisionStep
from .node_fence import NodeFence, verify_node_fence
from .provision import ProvisionError


def _verify_mutation_fence(session, ctx):
    fence = getattr(ctx, 'legacy_mutation_fence', None)
    if not isinstance(fence, NodeFence) or fence.node_id != str(ctx.node.id):
        raise ProvisionError('legacy mutation requires a matching node fence')
    connection = session.connection()
    if connection.dialect.name == 'sqlite':
        connection.exec_driver_sql('BEGIN IMMEDIATE')
        connection.info['node_fence_immediate'] = connection.get_transaction()
    if not verify_node_fence(connection, fence):
        raise ProvisionError('legacy mutation node fence is no longer live')


def ambiguous_legacy_mutation(session, node_id, *, current_job_id=None):
    rows = session.execute(
        select(ProvisionJob, ProvisionStep)
        .join(ProvisionStep, ProvisionStep.job_id == ProvisionJob.id)
        .where(ProvisionJob.node_id == node_id, ProvisionJob.run_kind == 'legacy_recovery')
    ).all()
    for job, step in rows:
        outputs = step.outputs
        if outputs is None:
            continue
        if not isinstance(outputs, dict):
            return True
        if any(outputs.get(key) is not None for key in (
                'legacy_mutation_intent', 'legacy_mutation_context', 'legacy_mutation_result')):
            return True
        if outputs.get('legacy_key_intent') and step.state != 'ok' and job.id != current_job_id:
            return True
    return False


def reserve_legacy_mutation(ctx, step_name, operation):
    with ctx.session_factory.begin() as session:
        _verify_mutation_fence(session, ctx)
        node = session.scalar(select(Node).where(Node.id == ctx.node.id).with_for_update())
        jobs = session.scalars(select(ProvisionJob).where(
            ProvisionJob.node_id == ctx.node.id,
            ProvisionJob.state.in_(('queued', 'running'))).with_for_update()).all()
        job_id = getattr(ctx, 'legacy_mutation_job_id', None)
        if (node is None or len(jobs) != 1 or jobs[0].id != job_id
                or jobs[0].state != 'running' or jobs[0].run_kind != 'legacy_recovery'
                or (jobs[0].options or {}) != ctx.options or not jobs[0].checkpoint_context):
            raise ProvisionError('legacy mutation reservation context changed')
        if ambiguous_legacy_mutation(session, ctx.node.id, current_job_id=job_id):
            raise ProvisionError('legacy mutation outcome is ambiguous; reconcile manually')
        rows = session.scalars(select(ProvisionStep).where(
            ProvisionStep.job_id == job_id, ProvisionStep.name == step_name,
            ProvisionStep.state == 'running').with_for_update()).all()
        if len(rows) != 1:
            raise ProvisionError('legacy mutation step is not running')
        row = rows[0]
        row.outputs = {**(row.outputs or {}), 'legacy_mutation_intent': operation,
                       'legacy_mutation_context': jobs[0].checkpoint_context}
        jobs[0].preflight_no_effect = False


def complete_legacy_mutation(ctx, step_name, operation):
    with ctx.session_factory.begin() as session:
        _verify_mutation_fence(session, ctx)
        session.scalar(select(Node).where(Node.id == ctx.node.id).with_for_update())
        job = session.scalar(select(ProvisionJob).where(
            ProvisionJob.id == ctx.legacy_mutation_job_id).with_for_update())
        active_jobs = session.scalars(select(ProvisionJob).where(
            ProvisionJob.node_id == ctx.node.id,
            ProvisionJob.state.in_(('queued', 'running'))).with_for_update()).all()
        rows = session.scalars(select(ProvisionStep).where(
            ProvisionStep.job_id == ctx.legacy_mutation_job_id,
            ProvisionStep.name == step_name).with_for_update()).all()
        if (len(active_jobs) != 1 or active_jobs[0].id != ctx.legacy_mutation_job_id
                or not job or job.node_id != ctx.node.id or job.state != 'running'
                or job.run_kind != 'legacy_recovery' or (job.options or {}) != ctx.options
                or not job.checkpoint_context or len(rows) != 1):
            raise ProvisionError('legacy mutation completion context changed; reconcile manually')
        row = rows[0]
        if (row.state != 'running' or not isinstance(row.outputs, dict)
                or row.outputs.get('legacy_mutation_intent') != operation
                or row.outputs.get('legacy_mutation_context') != job.checkpoint_context):
            raise ProvisionError('legacy mutation completion context changed; reconcile manually')
        result = row.outputs.get('legacy_mutation_result')
        if result is not None and result != {'operation': operation, 'status': 'remote_success'}:
            raise ProvisionError('legacy mutation result conflicts; reconcile manually')
        # Keep the reservation until the step and its outputs can be committed
        # atomically; an SSH response alone does not complete the local step.
        row.outputs = {**row.outputs, 'legacy_mutation_result': {
            'operation': operation, 'status': 'remote_success',
        }}
