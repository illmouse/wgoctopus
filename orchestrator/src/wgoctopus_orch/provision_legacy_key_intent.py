"""Durable intent for legacy pull-key creation."""
import re
import secrets

from sqlalchemy import select

from .models import ProvisionJob, ProvisionStep
from .provision import ProvisionError
from .provision_steps import AGENT_DIR, sh


def key_creation_intent(ctx):
    from .provision_legacy_mutation import _verify_mutation_fence

    with ctx.session_factory.begin() as session:
        _verify_mutation_fence(session, ctx)
        jobs = session.scalars(select(ProvisionJob).where(
            ProvisionJob.node_id == ctx.node.id,
            ProvisionJob.run_kind == 'legacy_recovery',
        ).order_by(ProvisionJob.id.desc()).with_for_update()).all()
        active = session.scalars(select(ProvisionJob).where(
            ProvisionJob.node_id == ctx.node.id,
            ProvisionJob.state.in_(('queued', 'running')),
        ).with_for_update()).all()
        if (len(active) != 1 or active[0].state != 'running'
                or active[0].run_kind != 'legacy_recovery'
                or active[0].id != getattr(ctx, 'legacy_mutation_job_id', None)):
            raise ProvisionError('legacy recovery key intent requires one running job')
        job = active[0]
        if (job.options or {}) != ctx.options or not job.checkpoint_context:
            raise ProvisionError('legacy recovery key intent context changed')
        row = session.scalar(select(ProvisionStep).where(
            ProvisionStep.job_id == job.id, ProvisionStep.name == 'node key',
            ProvisionStep.state == 'running').with_for_update())
        if row is None:
            raise ProvisionError('legacy recovery key step is not running')
        if (row.outputs is not None and not isinstance(row.outputs, dict)) or any(
                (row.outputs or {}).get(key) is not None for key in (
                    'legacy_mutation_intent', 'legacy_mutation_context', 'legacy_mutation_result')):
            raise ProvisionError('legacy mutation outcome is ambiguous; reconcile manually')
        intent = (row.outputs or {}).get('legacy_key_intent')
        for prior in jobs:
            if prior.id >= job.id or prior.state not in ('failed', 'cancelled'):
                continue
            if (prior.options or {}).get('legacy_recovery_job_id') != ctx.options.get('legacy_recovery_job_id'):
                continue
            old = session.scalar(select(ProvisionStep).where(
                ProvisionStep.job_id == prior.id, ProvisionStep.name == 'node key'))
            candidate = (old.outputs or {}).get('legacy_key_intent') if old else None
            if candidate:
                if prior.checkpoint_context != job.checkpoint_context:
                    raise ProvisionError('legacy recovery key intent context changed; reconcile manually')
                if intent is not None and intent != candidate:
                    raise ProvisionError('conflicting legacy recovery key intents; reconcile manually')
                intent = candidate
        if intent is None:
            intent = secrets.token_hex(32)
        if not isinstance(intent, str) or not re.fullmatch(r'[0-9a-f]{64}', intent):
            raise ProvisionError('invalid legacy recovery key intent; reconcile manually')
        row.outputs = {**(row.outputs or {}), 'legacy_key_intent': intent}
    return intent


async def create_intended_key(ctx, intent):
    if not isinstance(intent, str) or not re.fullmatch(r'[0-9a-f]{64}', intent):
        raise ProvisionError('invalid legacy recovery key intent; reconcile manually')
    directory = f'{AGENT_DIR}/.nodekey-recovery-{intent}'
    private = f'{AGENT_DIR}/nodekey'
    # The per-intent directory identifies the operation; flock serializes retries.
    script = f"""umask 077
install -d -m 0700 {AGENT_DIR}
if mkdir -m 0700 {directory} 2>/dev/null; then
    printf '%s\n' {intent} > {directory}/intent
fi
test -d {directory} && test ! -L {directory}
test -f {directory}/intent && test ! -L {directory}/intent
test "$(cat {directory}/intent)" = {intent}
exec 9< {directory}
flock -x 9
if test ! -e {directory}/key && test ! -L {directory}/key &&
   test ! -e {directory}/key.pub && test ! -L {directory}/key.pub; then
    test ! -e {private} && test ! -L {private}
    test ! -e {private}.pub && test ! -L {private}.pub
    ssh-keygen -q -t ed25519 -N '' -f {directory}/key
fi
test -f {directory}/key && test ! -L {directory}/key
test -f {directory}/key.pub && test ! -L {directory}/key.pub
if test ! -e {private} && test ! -L {private}; then ln {directory}/key {private}; fi
if test ! -e {private}.pub && test ! -L {private}.pub; then ln {directory}/key.pub {private}.pub; fi
test -f {private} && test ! -L {private} && cmp -s {directory}/key {private}
test -f {private}.pub && test ! -L {private}.pub && cmp -s {directory}/key.pub {private}.pub
"""
    from .provision_legacy_mutation import complete_legacy_mutation, reserve_legacy_mutation

    reserve_legacy_mutation(ctx, 'node key', 'create_node_key')
    try:
        result = await ctx.executor.run(sh(script), check=False)
    except Exception:  # noqa: BLE001 - do not persist remote error details
        raise ProvisionError('legacy recovery key creation interrupted; retry reconciliation') from None
    if result.rc:
        raise ProvisionError('legacy recovery key intent conflicts with remote files; reconcile manually')
    complete_legacy_mutation(ctx, 'node key', 'create_node_key')
