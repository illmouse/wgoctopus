from contextlib import asynccontextmanager

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.config import Settings
from wgoctopus_orch.health import HealthChecker
from wgoctopus_orch.models import Event, NodeObserved
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.service import create_node
from wgoctopus_orch.transport import DirectHttpTransport


def sessions(session):
    return sessionmaker(bind=session.get_bind(), expire_on_commit=False)


@pytest.mark.asyncio
async def test_health_checker_success_and_failure_transitions(session, fake_agent_factory, crypto):
    agent, = await fake_agent_factory()
    node = create_node(session, "health", "127.0.0.1", "test", agent_port=agent.port,
                       agent_token=agent.token, crypto=crypto)
    factory = sessions(session)
    settings = Settings(transport="direct", health_fail_threshold=2)
    checker = HealthChecker(factory, lambda _: DirectHttpTransport(settings, crypto=crypto), settings)
    await checker.check_once()
    observed = session.get(NodeObserved, node.id)
    assert observed.last_seen_at is not None and observed.healthy

    # A deterministic transport failure exercises consecutive failure handling.
    class Broken:
        @asynccontextmanager
        async def open(self, _node):
            raise ConnectionError("down")
            yield

    checker.transport_factory = lambda _: Broken()
    await checker.check_once()
    await checker.check_once()
    await checker.check_once()
    session.expire_all()
    assert session.get(NodeObserved, node.id).healthy is False
    assert len(session.scalars(select(Event).where(Event.kind == "node.unreachable")).all()) == 1

    checker.transport_factory = lambda _: DirectHttpTransport(settings, crypto=crypto)
    await checker.check_once()
    session.expire_all()
    assert session.get(NodeObserved, node.id).healthy
    assert len(session.scalars(select(Event).where(Event.kind == "node.recovered")).all()) == 1


@pytest.mark.asyncio
async def test_health_and_reconciler_deduplicate_connectivity_events(session, fake_agent_factory, crypto):
    agent, = await fake_agent_factory()
    node = create_node(session, "transitions", "127.0.0.1", "test", agent_port=agent.port,
                       agent_token=agent.token, crypto=crypto)
    factory = sessions(session)
    settings = Settings(transport="direct", health_fail_threshold=1)
    transport = DirectHttpTransport(settings, crypto=crypto)
    checker = HealthChecker(factory, lambda _: transport, settings)
    reconciler = Reconciler(factory, lambda _: transport, settings)

    class Broken:
        @asynccontextmanager
        async def open(self, _node):
            raise ConnectionError("down")
            yield

    checker.transport_factory = lambda _: Broken()
    await checker.check_once()
    reconciler._event(node.id, "node.unreachable", {})
    checker.transport_factory = lambda _: transport
    await checker.check_once()
    reconciler._event(node.id, "node.recovered", {})

    with factory() as db:
        kinds = db.scalars(select(Event.kind).where(
            Event.subject == str(node.id),
            Event.kind.in_(("node.unreachable", "node.recovered")),
        )).all()
    assert kinds.count("node.unreachable") == 1
    assert kinds.count("node.recovered") == 1
