from types import SimpleNamespace

import pytest
from sqlalchemy import event
from sqlalchemy.orm import sessionmaker

from test_bind_ack_guard import setup_route
from test_verified_bind_ack import Transport, response
from wgoctopus_orch import service
from wgoctopus_orch.models import NodeObserved
from wgoctopus_orch.push import push_node
from wgoctopus_orch.reconciler import NodeState, Reconciler
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
async def test_failed_status_write_cannot_reuse_old_ack(session, crypto):
    hop, first, instance = setup_route(session, crypto)
    second = service.create_node(session, 'backend2', '192.0.2.20', 'root',
                                 addresses=['192.0.2.21'], crypto=crypto)
    other = service.create_instance(session, 'wg1', 12001, '10.0.1.1/24', crypto=crypto)
    service.create_hop_link(session, hop.id, other.id, crypto=crypto)
    service.place(session, other.id, second.id, crypto=crypto)
    old = current_state(session, hop.id, crypto)
    service.set_placement_bind(session, instance.id, first.id, '192.0.2.11', crypto)
    service.set_placement_bind(session, other.id, second.id, '192.0.2.21', crypto)
    for node in (first, second):
        state = current_state(session, node.id, crypto)
        await push_node(session, node.id, transport=Transport([response(state)]), crypto=crypto)
        session.get(NodeObserved, node.id).state = NodeState.IN_SYNC.value
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    reconciler = Reconciler(factory, lambda n: Transport([RuntimeError('offline')]) if n.id == first.id
                            else Transport([response(current_state(session, n.id, crypto))]),
                            SimpleNamespace(reconcile_concurrency=1, reconcile_node_timeout=10,
                                            reconcile_max_backoff=60, reconcile_blocked_recheck=60,
                                            scrape_enabled=False), crypto=crypto)
    fired = False

    @event.listens_for(session.get_bind(), 'before_cursor_execute')
    def fail_status(conn, cursor, statement, parameters, context, executemany):
        nonlocal fired
        if not fired and statement.startswith('UPDATE node_observed SET state='):
            fired = True
            raise RuntimeError('status write failed')

    try:
        await reconciler.reconcile_once([first.id, second.id])
    finally:
        event.remove(session.get_bind(), 'before_cursor_execute', fail_status)
    assert fired
    with factory() as db:
        assert db.get(NodeObserved, first.id).state == NodeState.IN_SYNC.value
        assert current_state(db, hop.id, crypto) == old
    await reconciler.reconcile_once([second.id])
    with factory() as db:
        assert current_state(db, hop.id, crypto) == old
    reconciler.transport_factory = lambda n: Transport([response(current_state(session, n.id, crypto))])
    reconciler.kick(first.id, force=True)
    await reconciler.reconcile_once([first.id])
    with factory() as db:
        assert current_state(db, hop.id, crypto)['revision'] == old['revision'] + 1


@pytest.mark.asyncio
async def test_publication_locks_all_revisions_in_global_order(session, crypto):
    hop, first, instance = setup_route(session, crypto)
    second_hop = service.create_node(session, 'hop2', '192.0.2.2', 'root', kind='hop',
                                     hop_ip='192.0.2.2', wan_interface='eth0', crypto=crypto)
    second = service.create_node(session, 'backend2', '192.0.2.20', 'root',
                                 addresses=['192.0.2.21'], crypto=crypto)
    other = service.create_instance(session, 'wg1', 12001, '10.0.1.1/24', crypto=crypto)
    service.create_hop_link(session, hop.id, other.id, crypto=crypto)
    service.create_hop_link(session, second_hop.id, instance.id, crypto=crypto)
    service.place(session, other.id, second.id, crypto=crypto)
    for inst, node, ip in ((instance, first, '192.0.2.11'), (other, second, '192.0.2.21')):
        service.set_placement_bind(session, inst.id, node.id, ip, crypto)
        state = current_state(session, node.id, crypto)
        await push_node(session, node.id, transport=Transport([response(state)]), crypto=crypto)
        session.get(NodeObserved, node.id).state = NodeState.IN_SYNC.value
    session.commit()
    ids = {hop.id, second_hop.id, first.id, second.id}
    locks = []
    engine = session.get_bind()

    @event.listens_for(engine, 'before_cursor_execute')
    def track_locks(conn, cursor, statement, parameters, context, executemany):
        if statement.startswith('UPDATE node_revisions SET desired_revision=node_revisions.desired_revision'):
            locks.append(parameters[0])

    try:
        Reconciler(sessionmaker(bind=engine), lambda n: None, SimpleNamespace(),
                   crypto=crypto)._publish_ready_hops({first.id, second.id})
    finally:
        event.remove(engine, 'before_cursor_execute', track_locks)
    assert locks == sorted(ids)
