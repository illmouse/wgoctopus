import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import sessionmaker

from test_verified_bind_ack import Transport, response, setup_node
from wgoctopus_orch import service
from wgoctopus_orch.config import Settings
from wgoctopus_orch.models import Instance, NodeObserved
from wgoctopus_orch.push import PushStatus
from wgoctopus_orch.reconciler import NodeState, Reconciler


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', ['cas', 'status'])
async def test_transaction_failure_isolated_and_publication_continues(session, crypto, failure, monkeypatch):
    node, desired = setup_node(session, crypto)
    other = service.create_node(session, 'other', '192.0.2.20', 'root', crypto=crypto)
    ident, other_id = node.id, other.id
    session.commit()
    engine = session.get_bind()
    factory = sessionmaker(bind=engine)
    published = []
    reconciler = Reconciler(factory, lambda n: Transport([response(desired)]) if n.id == ident
                            else Transport([RuntimeError('offline')]),
                            Settings(scrape_enabled=False), crypto=crypto)
    monkeypatch.setattr(reconciler, '_retry_ready_hops', lambda fresh: published.append(fresh))
    fired = False

    @event.listens_for(engine, 'before_cursor_execute')
    def fail_transaction(conn, cursor, statement, parameters, context, executemany):
        nonlocal fired
        match = (statement.startswith('UPDATE node_revisions SET desired_revision=') if failure == 'cas'
                 else statement.startswith('UPDATE node_observed SET state='))
        if not fired and match:
            fired = True
            raise RuntimeError('injected transaction failure')

    try:
        outcomes = await reconciler.reconcile_once([ident, other_id])
    finally:
        event.remove(engine, 'before_cursor_execute', fail_transaction)
    assert fired
    assert set(outcomes) == {ident, other_id}
    assert any(outcome.status == PushStatus.FAILED for outcome in outcomes.values())
    assert published and reconciler._next


@pytest.mark.asyncio
async def test_bump_invalidates_committed_and_cached_status(session, crypto):
    node, desired = setup_node(session, crypto)
    ident = node.id
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    reconciler = Reconciler(factory, lambda _: Transport([response(desired)]),
                            Settings(scrape_enabled=False), crypto=crypto)
    await reconciler.reconcile_once([ident])
    assert reconciler.status()[ident].state == NodeState.IN_SYNC
    with factory.begin() as writer:
        writer.scalar(select(Instance).where(Instance.name == 'wg0')).listen_port = 12001
        assert service.bump_revision(writer, ident, crypto)
    with factory() as check:
        assert check.get(NodeObserved, ident).state == NodeState.DRIFT.value
    assert reconciler.status()[ident].state == NodeState.DRIFT
