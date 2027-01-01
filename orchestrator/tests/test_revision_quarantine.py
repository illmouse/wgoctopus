import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from test_verified_bind_ack import Transport, response, setup_node
from wgoctopus_orch.models import Event, NodeObserved
from wgoctopus_orch.push import PushStatus, push_node
from wgoctopus_orch.reconciler import NodeState, Reconciler
from wgoctopus_orch.config import Settings


@pytest.mark.asyncio
async def test_quarantine_survives_reconciler_restart_and_blocks_transport(session, crypto):
    node, desired = setup_node(session, crypto)
    ident = node.id
    session.commit()
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    ahead = dict(desired, revision=desired['revision'] + 1)
    transport = Transport([response(ahead, runtime_verified=False)])
    settings = Settings()
    reconciler = Reconciler(factory, lambda _: transport, settings, crypto=crypto)
    result = await reconciler.reconcile_once([ident])
    assert result[ident].status == PushStatus.REVISION_AHEAD
    assert reconciler.status()[ident].state == NodeState.BLOCKED_REVISION_AHEAD

    def no_connection(*args):
        pytest.fail('quarantined node opened its transport')

    blocked = Transport([])
    blocked.open = no_connection
    restarted = Reconciler(factory, lambda _: blocked, settings, crypto=crypto)
    result = await restarted.reconcile_once([ident])
    assert result[ident].status == PushStatus.REVISION_AHEAD
    session.expire_all()
    assert session.get(NodeObserved, ident).quarantine_node_revision == ahead['revision']
    events = session.scalars(select(Event).where(Event.kind == 'reconcile.error')).all()
    assert [event.data for event in events] == [{
        'error_kind': 'revision_ahead', 'node_revision': ahead['revision'],
        'desired_revision': desired['revision'],
    }]


@pytest.mark.asyncio
async def test_equal_revision_confirms_without_runtime_evidence(session, crypto):
    node, desired = setup_node(session, crypto)
    first = await push_node(session, node.id, transport=Transport([response(desired, runtime_verified=False)]),
                            crypto=crypto)
    assert first.status == PushStatus.OK
    assert session.get(NodeObserved, node.id).applied_revision == desired['revision']
    second = await push_node(session, node.id, transport=Transport([response(desired)]), crypto=crypto)
    assert second.status == PushStatus.UP_TO_DATE
    assert session.get(NodeObserved, node.id).applied_revision == desired['revision']
