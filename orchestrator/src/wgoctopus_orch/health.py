"""Periodic agent connectivity checks."""

import asyncio
import logging
from datetime import UTC, datetime

from sqlalchemy import select

from .agent_client import AgentClient
from .models import Event, Node, NodeObserved

log = logging.getLogger(__name__)


def record_connectivity_event(session, node_id, kind):
    """Avoid repeating the latest connectivity transition for a node."""
    latest = session.scalar(
        select(Event.kind)
        .where(Event.subject == str(node_id), Event.kind.in_(("node.unreachable", "node.recovered")))
        .order_by(Event.id.desc())
        .limit(1)
    )
    if latest == kind:
        return False
    session.add(Event(kind=kind, subject=str(node_id), data={}))
    return True


class HealthChecker:
    def __init__(self, session_factory, transport_factory, settings):
        self.session_factory = session_factory
        self.transport_factory = transport_factory
        self.settings = settings
        self.failures = {}

    async def check_once(self):
        with self.session_factory() as session:
            ids = list(session.scalars(select(Node.id).where(Node.enabled.is_(True))))
        semaphore = asyncio.Semaphore(getattr(self.settings, "reconcile_concurrency", 4))

        async def check(ident):
            async with semaphore:
                await self._check(ident)
        await asyncio.gather(*(check(ident) for ident in ids))

    async def _check(self, ident):
        error = None
        try:
            with self.session_factory() as session:
                node = session.get(Node, ident)
                if node is None or not node.enabled:
                    return
                transport = self.transport_factory(node)
                async with transport.open(node) as conn:
                    await AgentClient(conn, timeout=getattr(
                        self.settings, "agent_request_timeout", 30)).healthz()
        except Exception as exc:  # noqa: BLE001 - one node must not stop other checks.
            error = "unauthorized" if getattr(exc, "response", None) is not None and exc.response.status_code == 401 else "agent unreachable"
            log.debug("Health check failed for node %s (%s)", ident, type(exc).__name__)

        with self.session_factory() as session:
            observed = session.get(NodeObserved, ident)
            if observed is None:
                observed = NodeObserved(node_id=ident)
                session.add(observed)
            was_healthy = observed.healthy
            previous_error = observed.last_error
            if error is None:
                observed.last_seen_at = datetime.now(UTC)
                observed.healthy = True
                observed.last_error = None
                self.failures[ident] = 0
                if not was_healthy and previous_error:
                    record_connectivity_event(session, ident, "node.recovered")
            else:
                failures = self.failures.get(ident, 0) + 1
                self.failures[ident] = failures
                if failures >= getattr(self.settings, "health_fail_threshold", 3):
                    observed.healthy = False
                    observed.last_error = error
                    if was_healthy or previous_error is None:
                        record_connectivity_event(session, ident, "node.unreachable")
            session.commit()

    async def run(self, stop_event):
        while not stop_event.is_set():
            await self.check_once()
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=self.settings.health_interval)
            except TimeoutError:
                pass
