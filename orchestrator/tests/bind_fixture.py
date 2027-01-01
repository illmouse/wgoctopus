"""Model the reconciler's atomic successful push/status transaction."""

from sqlalchemy import select, update

from wgoctopus_orch.models import NodeObserved, NodeRevision
from wgoctopus_orch.push import PushStatus, push_node


async def push_in_sync(session, node_id, *, transport, crypto):
    result = await push_node(session, node_id, transport=transport, crypto=crypto, flush=False)
    assert result.status in (PushStatus.OK, PushStatus.UP_TO_DATE)
    quarantined = select(NodeObserved.node_id).where(
        NodeObserved.node_id == node_id,
        NodeObserved.quarantine_node_revision.is_not(None),
    ).exists()
    with session.no_autoflush:
        locked = session.execute(update(NodeRevision).where(
            NodeRevision.node_id == node_id,
            NodeRevision.desired_revision == result.revision,
            ~quarantined,
        ).values(desired_revision=NodeRevision.desired_revision))
    assert locked.rowcount == 1
    observed = next((item for item in session.new
                     if isinstance(item, NodeObserved) and item.node_id == node_id), None)
    if observed is None:
        observed = session.get(NodeObserved, node_id)
    assert observed is not None and observed.bind_ack_revision == result.revision
    observed.state = 'IN_SYNC'
    session.flush()
    return result
