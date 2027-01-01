import asyncio

import pytest
from sqlalchemy import event
from sqlalchemy.orm import sessionmaker

from test_verified_bind_ack import setup_node
from wgoctopus_orch import api
from wgoctopus_orch.config import Settings
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, Node, NodeObserved
from wgoctopus_orch.reconciler import NodeState, Reconciler


@pytest.mark.asyncio
async def test_invalidation_commit_failure_prevents_network(session, crypto):
    node, _ = setup_node(session, crypto)
    ident = node.id
    observed = session.get(NodeObserved, ident)
    observed.state = 'IN_SYNC'
    observed.bind_ack_revision = 1
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    calls = []
    reconciler = Reconciler(factory, lambda node: calls.append(node.id), Settings(scrape_enabled=False), crypto=crypto)

    def fail_commit(conn):
        raise RuntimeError('commit failed')

    event.listen(session.get_bind(), 'commit', fail_commit, once=True)
    result = await reconciler.reconcile_once([ident])
    assert result[ident].error == 'reconciliation failed'
    assert calls == []
    with factory() as check:
        observed = check.get(NodeObserved, ident)
        assert observed.state == 'IN_SYNC'
        assert observed.bind_ack_revision == 1


@pytest.mark.asyncio
async def test_startup_and_restart_clear_ack_before_publication(tmp_path, crypto, monkeypatch):
    engine = make_engine(f"sqlite:///{tmp_path / 'startup.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    with sessions.begin() as s:
        node = Node(name='backend', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'))
        s.add(node)
        s.flush()
        ident = node.id
        s.add(NodeObserved(node_id=ident, state='IN_SYNC', bind_ack_revision=7,
                           bind_ack_history_checksum='old', bind_ack_agent_checksum='old',
                           bind_ack_map={'wg0': '192.0.2.1'}, quarantine_node_revision=99))
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'true')

    class IdleReconciler:
        def __init__(self):
            self._kick = asyncio.Event()

        async def run(self, stop):
            await stop.wait()

    def build(*args, **kwargs):
        with sessions() as s:
            observed = s.get(NodeObserved, ident)
            assert observed.bind_ack_revision is None
            assert observed.state == NodeState.DRIFT.value
            assert observed.quarantine_node_revision == 99
        return IdleReconciler()

    monkeypatch.setattr(api, 'build_reconciler', build)
    monkeypatch.setattr(api, 'build_failover', lambda *args, **kwargs: None)
    try:
        for _ in range(2):
            app = api.create_app(session_factory=sessions, crypto=crypto, migrate=False)
            async with app.router.lifespan_context(app):
                with sessions() as s:
                    observed = s.get(NodeObserved, ident)
                    assert observed.bind_ack_revision is None
                    assert observed.bind_ack_history_checksum is None
                    assert observed.bind_ack_agent_checksum is None
                    assert observed.bind_ack_map is None
                    assert observed.quarantine_node_revision == 99
            with sessions.begin() as s:
                observed = s.get(NodeObserved, ident)
                observed.bind_ack_revision = 7
                observed.state = 'IN_SYNC'
    finally:
        engine.dispose()
