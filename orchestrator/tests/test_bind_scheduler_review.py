import asyncio
import copy
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy.orm import sessionmaker

from bind_fixture import push_in_sync
from test_bind_ack_guard import setup_route
from test_verified_bind_ack import Transport, response
from wgoctopus_orch import service
from wgoctopus_orch.push import push_node
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
async def test_run_loop_delivers_hop_after_backend_ack(session, crypto):
    hop, backend, instance = setup_route(session, crypto)
    old_hop = current_state(session, hop.id, crypto)
    service.set_placement_bind(session, instance.id, backend.id, '192.0.2.11', crypto)
    backend_state = current_state(session, backend.id, crypto)
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    stop = asyncio.Event()
    deliveries = []
    settings = SimpleNamespace(reconcile_concurrency=1, reconcile_interval=60)
    reconciler = Reconciler(factory, lambda node: None, settings, crypto=crypto)
    reconciler._next[hop.id] = float('inf')

    async def push(ident):
        with factory() as db:
            if ident == backend.id:
                result = await push_in_sync(db, ident, transport=Transport([response(backend_state)]), crypto=crypto)
            elif ident == hop.id:
                state = current_state(db, ident, crypto)
                class HopTransport(Transport):
                    async def request(self, method, path, **kwargs):
                        if method == 'PUT':
                            deliveries.append(copy.deepcopy(kwargs['json']))
                        return await super().request(method, path, **kwargs)

                result = await push_node(db, ident, transport=HopTransport([response(old_hop), (204, None), response(state)]), crypto=crypto)
                if state['revision'] > old_hop['revision']:
                    stop.set()
            db.commit()
            return result

    reconciler._one = push
    await asyncio.wait_for(reconciler.run(stop), timeout=3)
    assert len(deliveries) == 1
    assert deliveries[0]['revision'] == old_hop['revision'] + 1
    assert deliveries[0]['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
    with factory() as db:
        before = current_state(db, hop.id, crypto)
    reconciler._publish_ready_hops({backend.id})
    with factory() as db:
        assert current_state(db, hop.id, crypto) == before


@pytest.mark.asyncio
async def test_backend_change_during_ack_does_not_authorize_old_state(session, crypto):
    hop, backend, instance = setup_route(session, crypto)
    service.set_placement_bind(session, instance.id, backend.id, '192.0.2.11', crypto)
    old_backend = current_state(session, backend.id, crypto)
    old_hop = current_state(session, hop.id, crypto)
    session.commit()
    factory = sessionmaker(bind=session.get_bind())

    class ChangeDuringGet:
        @asynccontextmanager
        async def open(self, node):
            yield self

        async def request(self, method, path, **kwargs):
            with factory() as other:
                service.set_placement_bind(other, instance.id, backend.id, None, crypto)
                other.commit()
            status, payload = response(old_backend)
            return httpx.Response(status, json=payload, request=httpx.Request(method, 'http://agent' + path))

    with factory() as ack_session:
        await push_node(ack_session, backend.id, transport=ChangeDuringGet(), crypto=crypto)
        ack_session.commit()
    reconciler = Reconciler(factory, lambda node: None, SimpleNamespace(), crypto=crypto)
    reconciler._publish_ready_hops({backend.id})
    with factory() as db:
        assert current_state(db, hop.id, crypto) == old_hop


@pytest.mark.asyncio
async def test_backend_change_between_gate_and_publish(session, crypto, monkeypatch):
    hop, backend, instance = setup_route(session, crypto)
    service.set_placement_bind(session, instance.id, backend.id, '192.0.2.11', crypto)
    backend_state = current_state(session, backend.id, crypto)
    await push_in_sync(session, backend.id, transport=Transport([response(backend_state)]), crypto=crypto)
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    original = service._checksum
    changed = False

    def change_after_gate(db, node_id, key):
        nonlocal changed
        result = original(db, node_id, key)
        if node_id == hop.id and not changed:
            changed = True
            with factory() as other:
                service.set_placement_bind(other, instance.id, backend.id, None, crypto)
                other.commit()
        return result

    monkeypatch.setattr(service, '_checksum', change_after_gate)
    reconciler = Reconciler(factory, lambda node: None, SimpleNamespace(), crypto=crypto)
    reconciler._retry_ready_hops({backend.id})
    assert changed
    with factory() as db:
        published = current_state(db, hop.id, crypto)
        assert published['hop']['routes'][0]['backend_ip'] != '192.0.2.11'


@pytest.mark.asyncio
async def test_multiple_hops_failure_rolls_back_without_losing_kick(session, crypto, monkeypatch):
    hop, backend, instance = setup_route(session, crypto)
    second = service.create_node(session, 'hop2', '192.0.2.2', 'root', kind='hop',
                                 hop_ip='192.0.2.2', wan_interface='eth0', crypto=crypto)
    service.create_hop_link(session, second.id, instance.id, crypto=crypto)
    service.set_placement_bind(session, instance.id, backend.id, '192.0.2.11', crypto)
    state = current_state(session, backend.id, crypto)
    await push_in_sync(session, backend.id, transport=Transport([response(state)]), crypto=crypto)
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    with factory() as db:
        before = {ident: current_state(db, ident, crypto) for ident in (hop.id, second.id)}
    original = service.bump_revision
    calls = []

    def fail_second(db, ident, *args, **kwargs):
        calls.append(ident)
        if len(calls) == 2:
            raise RuntimeError('injected failure')
        return original(db, ident, *args, **kwargs)

    monkeypatch.setattr(service, 'bump_revision', fail_second)
    reconciler = Reconciler(factory, lambda node: None, SimpleNamespace(), crypto=crypto)
    reconciler._retry_ready_hops({backend.id})
    assert len(calls) == 2
    with factory() as db:
        assert {ident: current_state(db, ident, crypto) for ident in before} == before
    assert not reconciler._kicks
    assert not reconciler._forced

    monkeypatch.setattr(service, 'bump_revision', original)
    kicks = []
    original_kick = reconciler.kick

    def check_committed_kick(ident, force=False):
        with factory() as db:
            states = {node_id: current_state(db, node_id, crypto) for node_id in before}
        for node_id, published in states.items():
            assert published['revision'] == before[node_id]['revision'] + 1
            assert published['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
        kicks.append((ident, force))
        original_kick(ident, force=force)

    monkeypatch.setattr(reconciler, 'kick', check_committed_kick)
    reconciler._retry_ready_hops({backend.id})
    assert set(kicks) == {(hop.id, True), (second.id, True)}
    assert reconciler._kicks == {hop.id, second.id}
    assert reconciler._forced == {hop.id, second.id}
