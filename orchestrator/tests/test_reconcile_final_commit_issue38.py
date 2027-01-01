import asyncio
from contextlib import asynccontextmanager

import pytest
from sqlalchemy import event, select
from sqlalchemy.orm import Session, sessionmaker

from test_bind_ack_guard import setup_route
from test_verified_bind_ack import Transport, response, setup_node
from wgoctopus_orch import service
from wgoctopus_orch.config import Settings
from wgoctopus_orch.models import Event, Instance, NodeObserved
from wgoctopus_orch.push import PushStatus
from wgoctopus_orch.reconciler import NodeState, Reconciler
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
async def test_final_commit_failure_rolls_back_ack_and_success_event(session, crypto):
    node, desired = setup_node(session, crypto)
    ident = node.id
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    fired = False

    def fail_commit(db):
        nonlocal fired
        if not fired and any(isinstance(obj, NodeObserved) and obj.state == 'IN_SYNC'
                             for obj in list(db.new) + list(db.dirty)):
            fired = True
            db.flush()
            raise RuntimeError('injected final commit failure')

    event.listen(Session, 'before_commit', fail_commit)
    try:
        reconciler = Reconciler(factory, lambda _: Transport([response(desired)]),
                                Settings(scrape_enabled=False), crypto=crypto)
        outcome = (await reconciler.reconcile_once([ident]))[ident]
    finally:
        event.remove(Session, 'before_commit', fail_commit)
    assert fired and outcome.status == PushStatus.FAILED
    with factory() as db:
        observed = db.get(NodeObserved, ident)
        assert observed.bind_ack_revision is None
        assert observed.state != NodeState.IN_SYNC.value
        assert not db.scalars(select(Event).where(Event.kind == 'push.ok', Event.subject == str(ident))).all()


@pytest.mark.asyncio
@pytest.mark.parametrize('change', ['desired', 'quarantine'])
async def test_concurrent_change_before_close_discards_positive_evidence(session, crypto, change):
    node, desired = setup_node(session, crypto)
    ident = node.id
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    closing, resume = asyncio.Event(), asyncio.Event()

    class PausedClose(Transport):
        @asynccontextmanager
        async def open(self, node):
            async with super().open(node) as conn:
                yield conn
                closing.set()
                await resume.wait()

    reconciler = Reconciler(factory, lambda _: PausedClose([response(desired)]),
                            Settings(scrape_enabled=False), crypto=crypto)
    task = asyncio.create_task(reconciler.reconcile_once([ident]))
    try:
        await asyncio.wait_for(closing.wait(), 5)
        with factory.begin() as db:
            if change == 'desired':
                db.scalar(select(Instance).where(Instance.name == 'wg0')).listen_port = 12001
                assert service.bump_revision(db, ident, crypto)
            else:
                observed = db.get(NodeObserved, ident)
                if observed is None:
                    observed = NodeObserved(node_id=ident)
                    db.add(observed)
                observed.quarantine_node_revision = desired['revision'] + 10
    finally:
        resume.set()
    outcome = (await asyncio.wait_for(task, 5))[ident]
    assert outcome.status == PushStatus.RUNTIME_UNVERIFIED
    with factory() as db:
        observed = db.get(NodeObserved, ident)
        assert observed.bind_ack_revision is None
        assert observed.state != NodeState.IN_SYNC.value
        assert observed.quarantine_node_revision == (desired['revision'] + 10 if change == 'quarantine' else None)
        assert not db.scalars(select(Event).where(Event.kind == 'push.ok', Event.subject == str(ident))).all()


@pytest.mark.asyncio
async def test_real_reconciler_publishes_after_separate_backend_passes(session, crypto):
    hop, first, instance = setup_route(session, crypto)
    second = service.create_node(session, 'backend2', '192.0.2.20', 'root',
                                 addresses=['192.0.2.21'], crypto=crypto)
    other = service.create_instance(session, 'wg1', 12001, '10.0.1.1/24', crypto=crypto)
    service.create_hop_link(session, hop.id, other.id, crypto=crypto)
    service.place(session, other.id, second.id, crypto=crypto)
    old = current_state(session, hop.id, crypto)
    service.set_placement_bind(session, instance.id, first.id, '192.0.2.11', crypto)
    service.set_placement_bind(session, other.id, second.id, '192.0.2.21', crypto)
    first_id, second_id, hop_id = first.id, second.id, hop.id
    states = {first_id: current_state(session, first_id, crypto),
              second_id: current_state(session, second_id, crypto)}
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    reconciler = Reconciler(factory, lambda n: Transport([response(states[n.id])]),
                            Settings(scrape_enabled=False), crypto=crypto)
    assert (await reconciler.reconcile_once([first_id]))[first_id].status in {PushStatus.OK, PushStatus.UP_TO_DATE}
    with factory() as db:
        assert current_state(db, hop_id, crypto) == old
        assert db.get(NodeObserved, first_id).state == NodeState.IN_SYNC.value
    assert (await reconciler.reconcile_once([second_id]))[second_id].status in {PushStatus.OK, PushStatus.UP_TO_DATE}
    with factory() as db:
        result = current_state(db, hop_id, crypto)
        assert result['revision'] == old['revision'] + 1
        assert {route['backend_ip'] for route in result['hop']['routes']} == {'192.0.2.11', '192.0.2.21'}
