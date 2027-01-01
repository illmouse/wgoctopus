"""Memory-only periodic desired-state reconciliation."""

import asyncio
import logging
import random
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select, update

from .agent_client import AgentClient
from .agent_metrics import extract_peer_stats, parse_agent_metrics
from .device_stats import mark_node_stats_stale, record_peer_scrape
from .health import record_connectivity_event
from .models import Event, HopLink, Instance, Node, NodeObserved, NodeRevision, Peer, Placement, Probe, now_utc
from .node_writer import node_writer
from .probe_status import ProbeState, ProbeStatusTracker
from .push import PushOutcome, PushStatus, push_node
from .renderer import HopBindUnconfirmed, probe_iface_name
from .ssh_pool import SshBackoffError

log = logging.getLogger(__name__)


class NodeState(StrEnum):
    IN_SYNC = "IN_SYNC"
    SYNCING = "SYNCING"
    UNREACHABLE = "UNREACHABLE"
    BLOCKED_DANGEROUS = "BLOCKED_DANGEROUS"
    BLOCKED_REVISION_AHEAD = "BLOCKED_REVISION_AHEAD"
    BLOCKED_PINNED = "BLOCKED_PINNED"
    BLOCKED_INVALID = "BLOCKED_INVALID"
    BLOCKED_AUTH = "BLOCKED_AUTH"
    DISABLED = "DISABLED"
    UNKNOWN = "UNKNOWN"
    DRIFT = "DRIFT"
    OBSERVED = "OBSERVED"


@dataclass
class NodeStatus:
    state: NodeState = NodeState.UNKNOWN
    last_attempt_at: datetime | None = None
    next_attempt_at: datetime | None = None
    consecutive_failures: int = 0
    last_outcome: PushOutcome | None = None
    last_error: str | None = None
    last_duration_seconds: float | None = None


@dataclass
class Scrape:
    at: datetime
    ok: bool
    interfaces: dict
    peers: dict


@dataclass(frozen=True)
class ProbeStatus:
    state: ProbeState
    age_seconds: float | None


def invalidate_bind_acks(session, node_id=None):
    """Discard persisted bind evidence without changing revision quarantine."""
    query = update(NodeObserved)
    if node_id is not None:
        query = query.where(NodeObserved.node_id == node_id)
    session.execute(query.values(
        bind_ack_revision=None, bind_ack_history_id=None,
        bind_ack_history_checksum=None, bind_ack_agent_checksum=None, bind_ack_map=None,
    ))
    query = update(NodeObserved).where(NodeObserved.state == NodeState.IN_SYNC.value)
    if node_id is not None:
        query = query.where(NodeObserved.node_id == node_id)
    session.execute(query.values(state=NodeState.DRIFT.value, state_changed_at=now_utc()))


class Reconciler:
    def __init__(self, session_factory, transport_factory, settings, *, clock=time.monotonic,
                 sleep=asyncio.sleep, random_fn=random.random, crypto=None):
        self.session_factory, self.transport_factory, self.settings = session_factory, transport_factory, settings
        self.clock, self.sleep, self.random_fn = clock, sleep, random_fn
        self.crypto = crypto
        self.observation_only = getattr(settings, "reconcile_observation_only", False)
        self._status, self._next = {}, {}
        try:
            with self.session_factory() as session:
                if sa_inspect(session.get_bind()).has_table(NodeObserved.__tablename__):
                    for ident, state in session.execute(select(NodeObserved.node_id, NodeObserved.state)):
                        if state:
                            self._status[ident] = NodeStatus(state=NodeState(state))
        except (TypeError, AttributeError):
            pass
        self._forced, self._kicks = set(), set()
        self._failed_status_writes = set()
        self._outcomes = {}
        self._scrapes = {}
        self._loop = None
        self._loop_thread_id = None
        self._stats_refresh_at = {}
        self._stats_refresh_lock = threading.Lock()
        self._probe_tracker = ProbeStatusTracker(lambda: getattr(settings, "probe_stale_seconds", 180),
                                              lambda: getattr(settings, "probe_grace_seconds", 60))
        self._probe_statuses, self._last_probe_states = {}, {}
        self._kick = asyncio.Event()
        self.ssh_pool = None

    def kick(self, node_id, force=False):
        self._kicks.add(node_id)
        if force:
            self._forced.add(node_id)
        self._kick.set()

    def _publish_ready_hops(self, fresh_backends):
        from .renderer import active_placement
        # The placement marker survives restart, unlike an in-memory callback.
        from .service import bump_revision

        published = []
        with self.session_factory() as session:
            if session.get_bind().dialect.name == "sqlite":
                # SQLite must start a real outer transaction before the first SAVEPOINT.
                session.connection().exec_driver_sql("BEGIN")
            hop_ids = session.scalars(
                select(HopLink.hop_id).join(Placement, Placement.instance_id == HopLink.instance_id)
                .where(Placement.role == "active", Placement.bind_ack_required.is_(True)).distinct()
            ).all()
            plans = {}
            for hop_id in hop_ids:
                links = session.scalars(select(HopLink).where(HopLink.hop_id == hop_id))
                active = [active_placement(session, link.instance_id) for link in links]
                backends = {p.node_id for p in active
                            if p is not None and (p.bind_ip is not None or p.bind_ack_required)}
                if not backends.intersection(fresh_backends):
                    continue
                plans[hop_id] = backends
            # Lock all involved revisions in a single global order.
            lock_ids = set(plans) | set().union(*plans.values())
            locked_ids = set()
            for node_id in sorted(lock_ids):
                locked = session.execute(update(NodeRevision).where(
                    NodeRevision.node_id == node_id,
                ).values(desired_revision=NodeRevision.desired_revision))
                if locked.rowcount == 1:
                    locked_ids.add(node_id)
            for hop_id, backends in sorted(plans.items()):
                links = session.scalars(select(HopLink).where(HopLink.hop_id == hop_id))
                active = [active_placement(session, link.instance_id) for link in links]
                current = {p.node_id for p in active
                           if p is not None and (p.bind_ip is not None or p.bind_ack_required)}
                if current != backends or hop_id not in locked_ids:
                    continue
                ready = True
                for backend_id in sorted(backends):
                    backend = session.get(Node, backend_id)
                    ack = session.get(NodeObserved, backend_id)
                    if (backend_id not in locked_ids or backend_id in self._failed_status_writes
                            or backend is None or not backend.enabled
                            or (backend_id not in fresh_backends
                                and (ack is None or ack.state != NodeState.IN_SYNC.value))):
                        ready = False
                        break
                if not ready:
                    continue
                observed = session.get(NodeObserved, hop_id)
                if observed is not None and observed.quarantine_node_revision is not None:
                    continue
                try:
                    if bump_revision(session, hop_id, self.crypto, reason="placement.bind_acknowledged"):
                        published.append(hop_id)
                except HopBindUnconfirmed:
                    continue
            session.commit()
        for hop_id in published:
            self.kick(hop_id, force=True)

    def _retry_ready_hops(self, fresh_backends):
        try:
            self._publish_ready_hops(fresh_backends)
        except Exception:  # Retry from durable placement state on the next pass.
            log.exception("Failed to publish ready hops")

    async def reconcile_once(self, node_ids=None):
        with self.session_factory() as session:
            query = select(Node.id)
            if node_ids is not None:
                query = query.where(Node.id.in_(node_ids))
            records = list(session.execute(select(Node.id, Node.enabled)))
        requested = set(node_ids) if node_ids is not None else {i for i, _ in records}
        for ident, enabled in records:
            if ident in requested and not enabled:
                self._status[ident] = NodeStatus(state=NodeState.DISABLED)
                with self.session_factory() as session:
                    observed = session.get(NodeObserved, ident)
                    if observed is None:
                        observed = NodeObserved(node_id=ident)
                        session.add(observed)
                    if observed.state != NodeState.DISABLED.value:
                        observed.state = NodeState.DISABLED.value
                        observed.state_changed_at = now_utc()
                    session.commit()
        ids = [ident for ident, enabled in records if enabled and ident in requested]
        semaphore = asyncio.Semaphore(self.settings.reconcile_concurrency)

        async def run(ident):
            if self.clock() < self._next.get(ident, float("-inf")) and ident not in self._forced:
                return ident, None
            self._forced.discard(ident)
            async with semaphore:
                try:
                    return ident, await self._one(ident)
                except Exception:  # A status transaction must not abort other nodes.
                    log.exception("Reconcile transaction failed for node %s", ident)
                    self._failed_status_writes.add(ident)
                    previous = self._status.get(ident, NodeStatus())
                    failures = previous.consecutive_failures + 1
                    delay = min(5 * 2 ** (failures - 1), self.settings.reconcile_max_backoff)
                    self._next[ident] = self.clock() + delay
                    outcome = PushOutcome(PushStatus.FAILED, error="reconciliation failed")
                    self._status[ident] = NodeStatus(state=NodeState.UNREACHABLE,
                                                     consecutive_failures=failures,
                                                     last_outcome=outcome)
                    self._outcomes[outcome.status.value] = self._outcomes.get(outcome.status.value, 0) + 1
                    return ident, outcome

        pairs = await asyncio.gather(*(run(i) for i in ids))
        if not self.observation_only:
            self._failed_status_writes.difference_update(
                i for i, outcome in pairs if outcome is not None
                and outcome.status in {PushStatus.OK, PushStatus.UP_TO_DATE} and outcome.error is None
            )
            # A fresh success triggers publication; other ACKs must remain in sync.
            self._retry_ready_hops({i for i, outcome in pairs if outcome is not None
                                   and outcome.status in {PushStatus.OK, PushStatus.UP_TO_DATE}
                                   and outcome.error is None})
        return {i: outcome for i, outcome in pairs if outcome is not None}

    async def _one(self, ident, allow_dangerous=False):
        async with node_writer(self.session_factory, ident):
            return await self._push_one(ident, allow_dangerous)

    async def _push_one(self, ident, allow_dangerous=False):
        if self.observation_only:
            return await self._observe_one(ident)
        # Commit invalidation before opening a transport or attempting network I/O.
        with self.session_factory.begin() as session:
            invalidate_bind_acks(session, ident)
        previous = self._status.get(ident, NodeStatus())
        started = datetime.now().astimezone()
        push_started = self.clock()
        node_name = None
        try:
            with self.session_factory() as session:
                node = session.get(Node, ident)
                if node is None or not node.enabled:
                    outcome = PushOutcome(PushStatus.SKIPPED_DISABLED)
                    self._outcomes[outcome.status.value] = self._outcomes.get(outcome.status.value, 0) + 1
                    return outcome
                node_name = node.name
                observed = session.get(NodeObserved, ident)
                if observed is not None and observed.quarantine_node_revision is not None:
                    outcome = PushOutcome(PushStatus.REVISION_AHEAD, error="node revision quarantine requires operator action")
                else:
                    outcome = await asyncio.wait_for(
                        push_node(session, ident, transport=self.transport_factory(node),
                                  allow_dangerous=allow_dangerous, crypto=self.crypto, flush=False),
                        timeout=self.settings.reconcile_node_timeout)
                    if outcome.status in {PushStatus.OK, PushStatus.UP_TO_DATE}:
                        quarantined = select(NodeObserved.node_id).where(
                            NodeObserved.node_id == ident,
                            NodeObserved.quarantine_node_revision.is_not(None),
                        ).exists()
                        # Lock desired before flushing positive evidence.
                        with session.no_autoflush:
                            result = session.execute(update(NodeRevision).where(
                                NodeRevision.node_id == ident,
                                NodeRevision.desired_revision == outcome.revision,
                                ~quarantined,
                            ).values(desired_revision=NodeRevision.desired_revision))
                        if result.rowcount != 1:
                            session.rollback()
                            # Do not overwrite a newer reconciliation or quarantine.
                            session.execute(update(NodeObserved).where(
                                NodeObserved.node_id == ident,
                                NodeObserved.state.is_(None),
                                NodeObserved.quarantine_node_revision.is_(None),
                            ).values(state=NodeState.DRIFT.value, state_changed_at=now_utc()))
                            session.commit()
                            outcome = PushOutcome(PushStatus.RUNTIME_UNVERIFIED, outcome.revision,
                                                  error="desired revision changed during reconciliation")
                        else:
                            observed = next((obj for obj in session.new
                                             if isinstance(obj, NodeObserved) and obj.node_id == ident), None)
                            if observed is None:
                                observed = session.get(NodeObserved, ident)
                            if observed is None:
                                observed = NodeObserved(node_id=ident)
                                session.add(observed)
                            if observed.state != NodeState.IN_SYNC.value:
                                observed.state = NodeState.IN_SYNC.value
                                observed.state_changed_at = now_utc()
                            observed.last_seen_at = now_utc()
                            session.commit()
                    else:
                        session.commit()
        except SshBackoffError as exc:
            # Shared reconnect backoff: fail fast, same outcome as an unreachable agent, no event spam.
            log.debug("Reconcile skipped for node %s: %s", ident, exc)
            outcome = PushOutcome(PushStatus.FAILED, error="agent unreachable")
        except Exception as exc:  # noqa: BLE001 - one node must never stop the cycle
            log.warning("Reconcile failed for node %s (%s)", ident, type(exc).__name__)
            outcome = PushOutcome(PushStatus.FAILED, error="reconciliation failed")
            self._event(ident, "reconcile.error", {
                "node_name": node_name, "error_kind": type(exc).__name__,
            })

        duration = max(0.0, self.clock() - push_started)
        self._outcomes[outcome.status.value] = self._outcomes.get(outcome.status.value, 0) + 1
        states = {
            PushStatus.OK: NodeState.IN_SYNC, PushStatus.UP_TO_DATE: NodeState.IN_SYNC,
            PushStatus.SKIPPED_DISABLED: NodeState.DISABLED,
            PushStatus.PINNED: NodeState.BLOCKED_PINNED,
            PushStatus.BLOCKED_DANGEROUS: NodeState.BLOCKED_DANGEROUS,
            PushStatus.REVISION_AHEAD: NodeState.BLOCKED_REVISION_AHEAD,
            PushStatus.RUNTIME_UNVERIFIED: NodeState.DRIFT,
            PushStatus.INVALID: NodeState.BLOCKED_INVALID, PushStatus.UNAUTHORIZED: NodeState.BLOCKED_AUTH,
            PushStatus.FAILED: NodeState.UNREACHABLE,
        }
        state = states[outcome.status]
        failures = previous.consecutive_failures
        if state == NodeState.UNREACHABLE:
            failures += 1
            base = min(5 * 2 ** (failures - 1), self.settings.reconcile_max_backoff)
            delay = min(base * (.8 + .4 * self.random_fn()), self.settings.reconcile_max_backoff)
            self._next[ident] = self.clock() + delay
            if previous.state not in {NodeState.UNREACHABLE, NodeState.UNKNOWN}:
                self._event(ident, "node.unreachable", {})
        elif state.name.startswith("BLOCKED_"):
            failures = 0
            self._next[ident] = self.clock() + self.settings.reconcile_blocked_recheck
            if state != previous.state and state != NodeState.BLOCKED_REVISION_AHEAD:
                self._event(ident, "node.blocked", {"kind": state.value})
        else:
            self._next.pop(ident, None)
            if previous.state == NodeState.UNREACHABLE:
                self._event(ident, "node.recovered", {})
            elif state == NodeState.IN_SYNC and previous.state not in {NodeState.UNKNOWN, NodeState.IN_SYNC}:
                self._event(ident, "node.in_sync", {})
            failures = 0
        self._status[ident] = NodeStatus(state, started, None, failures, outcome,
                                         outcome.error if outcome.error in {"unauthorized", "agent unreachable", "agent request timed out", "agent request failed"} else None,
                                           duration)
        if state != NodeState.IN_SYNC and outcome.error != "desired revision changed during reconciliation":
            with self.session_factory() as session:
                observed = session.get(NodeObserved, ident)
                if observed is None:
                    observed = NodeObserved(node_id=ident)
                    session.add(observed)
                if observed.state != state.value:
                    observed.state = state.value
                    observed.state_changed_at = now_utc()
                session.commit()
        if state == NodeState.IN_SYNC:
            await self._scrape(ident)
        self._evaluate_probes(ident)
        # Expose monotonic retry deadlines as UTC timestamps only where meaningful.
        return outcome

    async def _observe_one(self, ident):
        started = datetime.now().astimezone()
        state = NodeState.UNKNOWN
        outcome = PushOutcome(PushStatus.FAILED, error="observation unavailable")
        try:
            with self.session_factory() as session:
                node = session.get(Node, ident)
                if node is None or not node.enabled:
                    return PushOutcome(PushStatus.SKIPPED_DISABLED)
                revision = session.get(NodeRevision, ident)
                async with self.transport_factory(node).open(node) as conn:
                    self._require_observation_identity(conn, node)
                    remote_revision, _, _ = await asyncio.wait_for(
                        AgentClient(conn).get_state(), timeout=self.settings.reconcile_node_timeout)
                    self._require_observation_identity(conn, node)
                if type(remote_revision) is not int or remote_revision < 0:
                    raise ValueError("invalid agent revision")
                drift = revision is not None and revision.desired_revision != remote_revision
                state = NodeState.DRIFT if drift else NodeState.OBSERVED
                outcome = PushOutcome(PushStatus.UP_TO_DATE, remote_revision,
                                      error="remote state drift" if drift else None)
        except Exception as exc:
            log.debug("Observation failed for node %s (%s)", ident, type(exc).__name__)
        self._status[ident] = NodeStatus(state=state, last_attempt_at=started, last_outcome=outcome)
        self._outcomes[outcome.status.value] = self._outcomes.get(outcome.status.value, 0) + 1
        if state in {NodeState.OBSERVED, NodeState.DRIFT}:
            await self._scrape(ident)
        return outcome

    @staticmethod
    def _require_observation_identity(conn, node):
        receipt = conn.verified_identity_receipt()
        address = (node.ssh_host, node.ssh_port, node.ssh_user, node.agent_port, node.mgmt_mode)
        if (receipt is None or receipt.node_key != node.id or receipt.address != address or
                not conn.diagnostic_connection_current()):
            raise ValueError("verified node identity required")

    async def _scrape(self, ident):
        if not getattr(self.settings, "scrape_enabled", True):
            return
        at = datetime.now(UTC)
        try:
            with self.session_factory() as session:
                node = session.get(Node, ident)
                if node is None or node.kind != "awg":
                    return
                transport = self.transport_factory(node)
                async def fetch():
                    async with transport.open(node) as conn:
                        if self.observation_only:
                            self._require_observation_identity(conn, node)
                        text = await AgentClient(conn, timeout=getattr(
                            self.settings, "scrape_timeout", 10)).metrics_text()
                        samples = parse_agent_metrics(text)
                        if not samples:
                            raise ValueError("metrics response contains no valid samples")
                        if self.observation_only:
                            self._require_observation_identity(conn, node)
                    with self.session_factory() as seen_session:
                        observed = seen_session.get(NodeObserved, ident)
                        if observed is None:
                            observed = NodeObserved(node_id=ident)
                            seen_session.add(observed)
                        observed.last_seen_at = now_utc()
                        seen_session.commit()
                    return extract_peer_stats(samples)
            interfaces, peers = await asyncio.wait_for(
                    fetch(), timeout=getattr(self.settings, "scrape_timeout", 10))
            with self.session_factory() as session:
                record_peer_scrape(
                    session,
                    ident,
                    peers,
                    at=at,
                    retention_days=getattr(self.settings, "stats_retention_days", 30),
                )
                session.commit()
            self._scrapes[ident] = Scrape(at, True, interfaces, peers)
        except Exception as exc:  # noqa: BLE001 - scraping cannot affect reconciliation.
            log.debug("Metrics scrape failed for node %s (%s)", ident, type(exc).__name__)
            try:
                with self.session_factory() as session:
                    mark_node_stats_stale(session, ident)
                    session.commit()
            except Exception:  # noqa: BLE001 - stale markers are best-effort.
                log.debug("Could not mark peer stats stale for node %s", ident)
            previous = self._scrapes.get(ident)
            self._scrapes[ident] = Scrape(at, False,
                                          previous.interfaces if previous else {},
                                          previous.peers if previous else {})
        if not self.observation_only:
            self._evaluate_probes(ident)

    def _evaluate_probes(self, node_id):
        with self.session_factory() as session:
            probes = session.scalars(select(Probe).where(Probe.runner_node_id == node_id)).all()
            active_ids = set(session.scalars(select(Probe.id)).all())
            for ident in set(self._probe_tracker.records) - active_ids:
                self._probe_tracker.discard(ident)
                self._probe_statuses.pop(ident, None)
                self._last_probe_states.pop(ident, None)
            scrape = self._scrapes.get(node_id)
            observed = session.get(NodeObserved, node_id)
            in_sync = (self._status.get(node_id, NodeStatus()).state == NodeState.IN_SYNC
                       and observed is not None and observed.state == NodeState.IN_SYNC.value)
            for probe in probes:
                peer = session.get(Peer, probe.peer_id)
                instance = session.get(Instance, probe.instance_id)
                state, age = self._probe_tracker.evaluate(probe.id, scrape, in_sync,
                    probe_iface_name(probe.id),
                    instance.public_key if peer and instance else "",
                    time.time())
                previous = self._last_probe_states.get(probe.id, ProbeState.UNKNOWN)
                if state != ProbeState.UNKNOWN and state != previous:
                    session.add(Event(kind="probe.up" if state == ProbeState.UP else "probe.down",
                        subject=str(probe.id), data={"probe_id": probe.id, "hop_id": probe.hop_id,
                        "instance_id": probe.instance_id, "runner_node_id": probe.runner_node_id,
                        **({"age_seconds": age} if age is not None else {})}))
                    self._last_probe_states[probe.id] = state
                self._probe_statuses[probe.id] = ProbeStatus(state, age)
            session.commit()

    def probe_statuses(self):
        return dict(self._probe_statuses)

    def forget_probe(self, probe_id):
        self._probe_tracker.discard(probe_id)
        self._probe_statuses.pop(probe_id, None)
        self._last_probe_states.pop(probe_id, None)

    def scrapes(self):
        return dict(self._scrapes)

    def counters(self):
        """Return in-memory reconcile totals; counters reset on process restart."""
        return dict(self._outcomes)

    def _event(self, ident, kind, data):
        with self.session_factory() as session:
            if kind in {"node.unreachable", "node.recovered"}:
                record_connectivity_event(session, ident, kind)
            else:
                session.add(Event(kind=kind, subject=str(ident), data=data))
            session.commit()

    def status(self):
        from dataclasses import replace

        result = {ident: replace(status) for ident, status in self._status.items()}
        with self.session_factory() as session:
            for ident, status in result.items():
                if status.state == NodeState.IN_SYNC:
                    observed = session.get(NodeObserved, ident)
                    if observed is None or observed.state != NodeState.IN_SYNC.value:
                        status.state = NodeState.DRIFT
        for ident, status in result.items():
            if ident in self._next:
                remaining = max(0, self._next[ident] - self.clock())
                from datetime import UTC, timedelta
                status.next_attempt_at = datetime.now(UTC) + timedelta(seconds=remaining)
        return result

    async def apply_dangerous(self, node_id):
        if self.observation_only:
            return PushOutcome(PushStatus.FAILED, error="apply disabled in observation-only mode")
        self._event(node_id, "reconcile.dangerous_override_refused", {"code": "preview_unavailable"})
        return PushOutcome(PushStatus.FAILED, code="preview_unavailable",
                           error="A live apply preview and bound approval are required before dangerous changes can be applied.")
    def refresh_stats_sync(self, node_ids, timeout=2.5):
        """Request a rate-limited scrape from a synchronous read endpoint."""
        loop = self._loop
        if loop is None or loop.is_closed() or threading.get_ident() == self._loop_thread_id:
            return False
        if isinstance(node_ids, int):
            node_ids = (node_ids,)
        now = time.monotonic()
        with self._stats_refresh_lock:
            selected = [
                node_id for node_id in set(node_ids)
                if now - self._stats_refresh_at.get(node_id, float("-inf")) >= 15
            ]
            for node_id in selected:
                self._stats_refresh_at[node_id] = now
        if not selected:
            return False

        async def refresh():
            await asyncio.gather(*(self._scrape(node_id) for node_id in selected))

        future = asyncio.run_coroutine_threadsafe(refresh(), loop)
        try:
            future.result(timeout=max(0.1, min(timeout, 3)))
            return True
        except Exception:  # noqa: BLE001 - read refresh must not fail the request.
            future.cancel()
            return False

    async def run(self, stop_event):
        self._loop = asyncio.get_running_loop()
        self._loop_thread_id = threading.get_ident()
        while not stop_event.is_set():
            self._kick.clear()
            await self.reconcile_once()
            waiter = asyncio.create_task(self._kick.wait())
            stopper = asyncio.create_task(stop_event.wait())
            done, pending = await asyncio.wait((waiter, stopper), timeout=self.settings.reconcile_interval,
                                               return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            if stopper in done:
                break
            if waiter in done:
                ids, self._kicks = self._kicks, set()
                await self.reconcile_once(ids)


def build_reconciler(settings, session_factory=None, pull_server=None):
    from .db import require_consumer
    require_consumer(session_factory)
    from .ssh_pool import SshPool
    from .transport import RoutingTransport
    pool = SshPool(settings, session_factory=session_factory) if settings.transport == "ssh" else None
    reconciler = Reconciler(session_factory, lambda _node: RoutingTransport(settings, pull_server, pool=pool), settings)
    reconciler.ssh_pool = pool
    return reconciler
