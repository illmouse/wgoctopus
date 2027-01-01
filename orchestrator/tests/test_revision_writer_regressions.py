import asyncio
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker
from test_verified_bind_ack import Transport, response, setup_node

from wgoctopus_orch import key_rotation, service
from wgoctopus_orch.alerts import AlertDispatcher
from wgoctopus_orch.config import Settings
from wgoctopus_orch.failover import FailoverEngine, FailoverError
from wgoctopus_orch.models import Event, FailoverProposal, Instance, NodeObserved, now_utc
from wgoctopus_orch.push import PushStatus
from wgoctopus_orch.reconciler import NodeState, Reconciler


@pytest.mark.asyncio
async def test_rotation_waits_for_reconcile_quarantine(session, crypto, monkeypatch):
    node, desired = setup_node(session, crypto)
    ident = node.id
    session.commit()
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    entered, finish = asyncio.Event(), asyncio.Event()

    class PausedTransport(Transport):
        async def request(self, *args, **kwargs):
            entered.set()
            await finish.wait()
            return await super().request(*args, **kwargs)

    async def forbidden(*args, **kwargs):
        pytest.fail("rotation entered SSH workflow")

    monkeypatch.setattr(key_rotation, "_rotate_node_ssh_key", forbidden)
    transport = PausedTransport([response(dict(desired, revision=desired["revision"] + 1))])
    reconciler = Reconciler(factory, lambda _: transport, Settings(), crypto=crypto)
    reconcile = asyncio.create_task(reconciler._one(ident))
    await asyncio.wait_for(entered.wait(), 2)
    rotation = asyncio.create_task(
        key_rotation.rotate_node_ssh_key(ident, Settings(), crypto, factory)
    )
    await asyncio.sleep(0)
    assert not rotation.done()
    finish.set()
    assert (await reconcile).status == PushStatus.REVISION_AHEAD
    with pytest.raises(key_rotation.KeyRotationError, match="revision_quarantine"):
        await rotation


def test_auto_failover_serializes_quarantine_before_switch(session, crypto, monkeypatch):
    node, _ = setup_node(session, crypto)
    other = service.create_node(session, "standby", "192.0.2.20", "root", crypto=crypto)
    instance = session.scalar(select(Instance))
    proposal = FailoverProposal(
        instance_id=instance.id,
        hop_id=node.id,
        from_node_id=node.id,
        to_node_id=other.id,
        state="pending",
        mode_at_creation="auto",
        reason="test",
        expires_at=now_utc() + timedelta(minutes=1),
    )
    session.add(proposal)
    session.commit()
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    ident = proposal.id
    engine = FailoverEngine(factory, None, Settings(), clock=lambda: 0)

    # The first placement check happens after admission. A second connection
    # cannot commit quarantine in the gap between admission and the switch.
    def check_write_lock(*args):
        from sqlalchemy.exc import OperationalError

        with factory() as contender:
            contender.connection().exec_driver_sql("PRAGMA busy_timeout=1")
            with pytest.raises(OperationalError, match="database is locked"):
                contender.connection().exec_driver_sql("BEGIN IMMEDIATE")
        raise FailoverError("test_barrier")

    monkeypatch.setattr("wgoctopus_orch.failover.active_placement", check_write_lock)
    with pytest.raises(FailoverError, match="test_barrier"):
        engine.confirm(ident, by="auto")
    observed = session.get(NodeObserved, node.id)
    if observed is None:
        observed = NodeObserved(node_id=node.id)
        session.add(observed)
    observed.quarantine_node_revision = 7
    session.commit()
    with pytest.raises(FailoverError, match="revision_quarantine"):
        engine.confirm(ident, by="auto")
    session.expire_all()
    assert session.get(FailoverProposal, ident).state == "pending"


@pytest.mark.asyncio
async def test_first_quarantine_alert_survives_missing_cursor(session):
    session.add(
        Event(
            kind="reconcile.error",
            subject="4",
            data={"error_kind": "revision_ahead", "node_revision": 4, "desired_revision": 3},
        )
    )
    session.commit()
    sent = []

    class Notifier:
        async def send(self, text):
            sent.append(text)

    dispatcher = AlertDispatcher(sessionmaker(bind=session.get_bind()), Notifier(), delay_seconds=0)
    for _ in range(3):
        await dispatcher.poll_once()
    assert len(sent) == 1
    assert "node revision 4 is higher than desired revision 3" in sent[0]


@pytest.mark.asyncio
async def test_lost_put_response_converges_on_verified_get_without_second_put(session, crypto):
    node, desired = setup_node(session, crypto)
    ident = node.id
    session.commit()
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    runtime = dict(desired, revision=0)
    methods = []

    class LostResponse(Transport):
        async def request(self, method, path, **kwargs):
            nonlocal runtime
            if path == "/v1/state":
                methods.append(method)
                if method == "PUT":
                    runtime = kwargs["json"]
                    raise httpx.ReadTimeout("response lost")
                status, payload = response(runtime)
                return httpx.Response(
                    status, json=payload, request=httpx.Request(method, "http://agent/v1/state")
                )
            return httpx.Response(404, request=httpx.Request(method, "http://agent" + path))

    reconciler = Reconciler(factory, lambda _: LostResponse([]), Settings(), crypto=crypto)
    assert (await reconciler._one(ident)).status == PushStatus.FAILED
    session.expire_all()
    assert session.get(NodeObserved, ident).applied_revision is None
    assert (await reconciler._one(ident)).status == PushStatus.OK
    assert reconciler.status()[ident].state == NodeState.IN_SYNC
    assert methods == ["GET", "PUT", "GET"]
