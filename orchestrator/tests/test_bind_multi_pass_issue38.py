from types import SimpleNamespace

import pytest
from sqlalchemy.orm import sessionmaker
from test_bind_ack_guard import setup_route
from test_verified_bind_ack import Transport, response

from wgoctopus_orch import service
from wgoctopus_orch.push import push_node
from wgoctopus_orch.reconciler import NodeState, Reconciler
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
@pytest.mark.parametrize('change_revision', [False, True])
async def test_separate_passes_and_revision_change(session, crypto, change_revision):
    hop, first, instance = setup_route(session, crypto)
    second = service.create_node(session, 'backend2', '192.0.2.20', 'root',
                                 addresses=['192.0.2.21'], crypto=crypto)
    other = service.create_instance(session, 'wg1', 12001, '10.0.1.1/24', crypto=crypto)
    service.create_hop_link(session, hop.id, other.id, crypto=crypto)
    service.place(session, other.id, second.id, crypto=crypto)
    old = current_state(session, hop.id, crypto)
    service.set_placement_bind(session, instance.id, first.id, '192.0.2.11', crypto)
    service.set_placement_bind(session, other.id, second.id, '192.0.2.21', crypto)
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    clock = [0.0]
    reconciler = Reconciler(factory, lambda node: None, SimpleNamespace(reconcile_concurrency=1),
                            crypto=crypto, clock=lambda: clock[0])
    calls = []

    async def one(ident):
        calls.append(ident)
        with factory() as db:
            state = current_state(db, ident, crypto)
            result = await push_node(db, ident, transport=Transport([response(state)]), crypto=crypto)
            from wgoctopus_orch.models import NodeObserved
            db.get(NodeObserved, ident).state = NodeState.IN_SYNC.value
            db.commit()
            return result

    reconciler._one = one
    await reconciler.reconcile_once([first.id])
    with factory() as db:
        assert current_state(db, hop.id, crypto) == old
    if change_revision:
        with factory() as db:
            service.set_placement_bind(db, instance.id, first.id, None, crypto)
            db.commit()
    reconciler._next[first.id] = 100.0
    await reconciler.reconcile_once([first.id, second.id])
    assert calls == [first.id, second.id]
    with factory() as db:
        result = current_state(db, hop.id, crypto)
        if change_revision:
            assert result == old
        else:
            assert result['revision'] == old['revision'] + 1
            assert {r['backend_ip'] for r in result['hop']['routes']} == {'192.0.2.11', '192.0.2.21'}
    if change_revision:
        clock[0] = 100.0
        await reconciler.reconcile_once([first.id])
        with factory() as db:
            result = current_state(db, hop.id, crypto)
            assert result['revision'] == old['revision'] + 1
            assert {r['backend_ip'] for r in result['hop']['routes']} == {'192.0.2.10', '192.0.2.21'}
