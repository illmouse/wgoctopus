import asyncio
from contextlib import asynccontextmanager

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
async def test_desired_changes_immediately_before_atomic_status_write(session, crypto):
    node, desired = setup_node(session, crypto)
    ident = node.id
    session.commit()
    engine = session.get_bind()
    factory = sessionmaker(bind=engine)
    changed = False

    @event.listens_for(engine, 'before_cursor_execute')
    def change_before_update(conn, cursor, statement, parameters, context, executemany):
        nonlocal changed
        if not changed and statement.startswith('UPDATE node_revisions SET desired_revision='):
            changed = True
            with factory.begin() as other:
                other.scalar(select(Instance).where(Instance.name == 'wg0')).listen_port = 12001
                assert service.bump_revision(other, ident, crypto, reason='atomic race')

    try:
        reconciler = Reconciler(factory, lambda _: Transport([response(desired)]),
                                Settings(scrape_enabled=False), crypto=crypto)
        outcome = (await reconciler.reconcile_once([ident]))[ident]
    finally:
        event.remove(engine, 'before_cursor_execute', change_before_update)
    assert changed
    assert outcome.status == PushStatus.RUNTIME_UNVERIFIED
    assert reconciler.status()[ident].state == NodeState.DRIFT
    with factory() as check:
        assert check.get(NodeObserved, ident).state == NodeState.DRIFT.value


@pytest.mark.asyncio
async def test_transport_close_does_not_hold_sqlite_writer(session, crypto):
    node, desired = setup_node(session, crypto)
    ident = node.id
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    closing, resume = asyncio.Event(), asyncio.Event()

    class PausedClose(Transport):
        @asynccontextmanager
        async def open(self, node):
            async with super().open(node) as conn:
                try:
                    yield conn
                finally:
                    closing.set()
                    await resume.wait()

    reconciler = Reconciler(factory, lambda _: PausedClose([response(desired)]),
                            Settings(scrape_enabled=False), crypto=crypto)
    task = asyncio.create_task(reconciler.reconcile_once([ident]))
    try:
        await asyncio.wait_for(closing.wait(), 5)
        with factory.begin() as other:
            other.scalar(select(Instance).where(Instance.name == 'wg0')).listen_port = 12001
            assert service.bump_revision(other, ident, crypto, reason='close race')
    finally:
        resume.set()
    result = await asyncio.wait_for(task, 5)
    assert result[ident].status == PushStatus.RUNTIME_UNVERIFIED
