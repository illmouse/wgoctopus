import asyncio

import httpx
import pytest
from sqlalchemy.orm import sessionmaker

from test_verified_bind_ack import Transport, response, setup_node
from wgoctopus_orch.agent_client import AgentClient, ErrorKind
from wgoctopus_orch.alerts import AlertDispatcher, TelegramNotifier
from wgoctopus_orch.config import Settings
from wgoctopus_orch.models import Event, NodeObserved
from wgoctopus_orch.push import PushStatus
from wgoctopus_orch.reconciler import NodeState, Reconciler


@pytest.mark.asyncio
@pytest.mark.parametrize(('body', 'expected'), [
    ('stale revision', ErrorKind.STALE_REVISION),
    ('legacy dangerous override is disabled', ErrorKind.DANGEROUS),
    ('unexpected conflict', ErrorKind.DANGEROUS),
])
async def test_conflict_classification(body, expected):
    class Connection:
        async def request(self, *args, **kwargs):
            return httpx.Response(409, text=body)

    result = await AgentClient(Connection()).put_state({'revision': 1})
    assert result.error_kind == expected


@pytest.mark.asyncio
async def test_equal_revision_ignores_stored_checksum_drift(session, crypto):
    node, desired = setup_node(session, crypto)
    ident = node.id
    observed = session.get(NodeObserved, ident)
    observed.applied_revision = desired['revision']
    observed.applied_checksum = 'old'
    session.commit()
    reconciler = Reconciler(sessionmaker(bind=session.get_bind()), lambda _: Transport([response(desired)]),
                            Settings(scrape_enabled=False), crypto=crypto)
    outcome = (await reconciler.reconcile_once([ident]))[ident]
    assert outcome.status == PushStatus.UP_TO_DATE
    assert reconciler.status()[ident].state == NodeState.IN_SYNC


@pytest.mark.asyncio
async def test_put_wait_does_not_hold_sqlite_write_lock(session, crypto):
    node, desired = setup_node(session, crypto)
    ident = node.id
    session.get(NodeObserved, ident).bind_ack_revision = 1
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    entered, finish = asyncio.Event(), asyncio.Event()

    class Paused(Transport):
        async def request(self, method, path, **kwargs):
            if method == 'PUT':
                entered.set()
                await finish.wait()
            return await super().request(method, path, **kwargs)

    transport = Paused([response(dict(desired, revision=desired['revision'] - 1)),
                        (204, {}), response(desired)])
    reconciler = Reconciler(factory, lambda _: transport, Settings(scrape_enabled=False), crypto=crypto)
    task = asyncio.create_task(reconciler._one(ident))
    try:
        await asyncio.wait_for(entered.wait(), 2)
        with factory() as contender:
            contender.connection().exec_driver_sql('PRAGMA busy_timeout=1')
            contender.connection().exec_driver_sql('BEGIN IMMEDIATE')
            contender.rollback()
    finally:
        finish.set()
        await task


@pytest.mark.asyncio
async def test_quarantine_bypasses_filter_and_retries_partial_delivery(session):
    class Client:
        def __init__(self):
            self.calls = []
            self.failed = False

        async def post(self, url, json):
            self.calls.append(json['chat_id'])
            if json['chat_id'] == 'b' and not self.failed:
                self.failed = True
                return httpx.Response(500)
            return httpx.Response(200, json={'ok': True})

    client = Client()
    notifier = TelegramNotifier('token', 'a,b', client=client)
    session.add(Event(kind='reconcile.error', subject='1', data={'error_kind': 'revision_ahead'}))
    session.commit()
    now = [0]
    dispatcher = AlertDispatcher(sessionmaker(bind=session.get_bind()), notifier, kinds=[], clock=lambda: now[0])
    await dispatcher.poll_once()
    await dispatcher.poll_once()
    assert client.calls == ['a', 'b']
    now[0] = 10
    await dispatcher.poll_once()
    assert client.calls == ['a', 'b', 'a', 'b']
