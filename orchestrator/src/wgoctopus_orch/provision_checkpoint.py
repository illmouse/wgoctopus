"""Validate and restore checkpoints from an explicit immediate retry parent."""

from copy import deepcopy

from sqlalchemy import select

from .models import ProvisionJob, ProvisionStep


class CheckpointError(ValueError):
    """The parent journal cannot safely be reused."""


OUTPUT_KEYS = {
    "detect": frozenset(("distro", "codename", "arch")),
    "node key": frozenset(("pull_public_key",)),
    "agent image": frozenset(("image", "agent_image_id", "agent_version", "image_id")),
}
READ_ONLY_STEPS = frozenset(("detect", "health check"))
CLEANUP_STEP = "host security"


def restore_checkpoints(session, job_id, *, job_override=None, target_override=None):
    """Copy completed parent steps into a pending retry and return restored outputs.

    The caller owns the transaction and must serialize changes to both journals.
    Validation precedes mutation; logs and timestamps are not copied.
    """
    job = job_override or session.get(ProvisionJob, job_id)
    if job is None or job.run_kind != "retry" or job.retry_of_job_id is None:
        raise CheckpointError("explicit retry lineage required")
    parent = session.get(ProvisionJob, job.retry_of_job_id)
    if (parent is None or parent.id == job.id or parent.node_id != job.node_id
            or parent.state not in ("failed", "cancelled") or parent.options != job.options):
        raise CheckpointError("incompatible retry parent")
    if not parent.checkpoint_context or job.checkpoint_context != parent.checkpoint_context:
        raise CheckpointError("checkpoint context unavailable or incompatible")
    if job.state != "queued":
        raise CheckpointError("retry must be queued")

    def steps_for(identifier):
        return session.scalars(select(ProvisionStep).where(ProvisionStep.job_id == identifier)
                               .order_by(ProvisionStep.seq).with_for_update()).all()

    source = steps_for(parent.id)
    target = target_override if target_override is not None else steps_for(job.id)
    if (not source or len(source) != len(target)
            or any(a.seq != i or b.seq != i or a.name != b.name
                   for i, (a, b) in enumerate(zip(source, target)))
            or len({step.name for step in source}) != len(source)):
        raise CheckpointError("incompatible step ordering")
    if any(step.state != "pending" or step.outputs is not None
           or step.started_at is not None or step.finished_at is not None or step.log
           for step in target):
        raise CheckpointError("retry journal is not pristine")

    completed = []
    outputs = {}
    boundary = False
    for step in source:
        if step.state in ("ok", "skipped") and not boundary:
            if step.outputs is not None:
                allowed = OUTPUT_KEYS.get(step.name, frozenset())
                if (not isinstance(step.outputs, dict)
                        or any(key not in allowed or not isinstance(value, str)
                               for key, value in step.outputs.items())):
                    raise CheckpointError("invalid step outputs")
                if outputs.keys() & step.outputs.keys():
                    raise CheckpointError("duplicate step outputs")
                outputs.update(deepcopy(step.outputs))
            completed.append(step)
        elif step.state == "pending":
            boundary = True
        elif step.state in ("running", "failed") and not boundary:
            if step.name not in READ_ONLY_STEPS and step.name != CLEANUP_STEP:
                raise CheckpointError("ambiguous interrupted mutation")
            boundary = True
        else:
            raise CheckpointError("invalid step state ordering")

    for old, new in zip(completed, target):
        new.state = old.state
        new.outputs = deepcopy(old.outputs)
    return outputs


def associate_historical_handoff(session, node_id, job_id):
    """Associate an explicitly selected legacy job, without granting retry trust.

    The caller must serialize this operation with provisioning and own the
    transaction (including BEGIN IMMEDIATE on SQLite). This records only the
    operator's selection; it does not reconstruct missing outputs or context.
    """
    from .models import Node, ProvisionHandoff

    node = session.scalar(select(Node).where(Node.id == node_id).with_for_update())
    handoff = session.scalar(select(ProvisionHandoff).where(
        ProvisionHandoff.node_id == node_id).with_for_update())
    job = session.scalar(select(ProvisionJob).where(
        ProvisionJob.id == job_id).with_for_update())
    if (node is None or handoff is None or job is None or job.node_id != node_id
            or job.state not in ("failed", "cancelled")
            or job.run_kind is not None or job.retry_of_job_id is not None
            or job.checkpoint_context is not None or handoff.origin_job_id is not None):
        raise CheckpointError("historical handoff association refused")
    active = session.scalar(select(ProvisionJob.id).where(
        ProvisionJob.node_id == node_id, ProvisionJob.state.in_(("queued", "running")))
        .limit(1))
    if active is not None:
        raise CheckpointError("historical handoff association requires an idle node")
    handoff.origin_job_id = job.id
