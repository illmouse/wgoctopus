"""Single-use, SSH-bound reviewed transactions. No legacy apply fallback."""
import asyncio
import copy
import hashlib
import json
import secrets
import sys
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone

from .models import Event, Node, NodeObserved
from .node_writer import node_writer
from .reconciler import invalidate_bind_acks
from .revision_history import checksum_state, current_state


EXECUTION_DEADLINE_SECONDS = 60


@asynccontextmanager
async def _deadline_transport(manager, deadline):
    # Cleanup has its own cancellation if the request used the deadline.
    async with asyncio.timeout_at(deadline):
        connection = await manager.__aenter__()
    try:
        yield connection
    except BaseException:
        exc = sys.exc_info()
        async with asyncio.timeout_at(deadline):
            suppressed = await manager.__aexit__(*exc)
        if not suppressed:
            raise
    else:
        async with asyncio.timeout_at(deadline):
            await manager.__aexit__(None, None, None)


class ReviewRefused(ValueError):
    pass


@dataclass(frozen=True)
class Review:
    actor: str
    node_id: int
    address: tuple
    desired_checksum: str
    desired_revision: int
    receipt: object
    identity_json: str
    plan_json: str
    expires: float


class ReviewStore:
    def __init__(self):
        self._records = {}
        self._lock = threading.Lock()
        self._node_locks = {}

    def node_lock(self, node_id):
        return self._node_locks.setdefault(node_id, asyncio.Lock())

    def issue(self, record):
        with self._lock:
            self._records = {k: v for k, v in self._records.items() if v.expires > time.monotonic()}
            if len(self._records) >= 128:
                raise ReviewRefused('review capacity exhausted')
            token = secrets.token_urlsafe(32)
            self._records[token] = record
            return token

    def consume(self, token, actor, node_id):
        with self._lock:
            record = self._records.pop(token, None)
        if record is None or record.expires <= time.monotonic() or record.actor != actor or record.node_id != node_id:
            raise ReviewRefused('review unavailable or expired')
        return record


def address(node):
    return (node.ssh_host, node.ssh_port, node.ssh_user, node.agent_port, node.mgmt_mode,
            node.agent_token_enc, node.ssh_private_key_enc, node.ssh_password_enc, node.ssh_key_id)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def check_node(session, node_id, expected_address, checksum, revision, crypto):
    session.expire_all()
    node = session.get(Node, node_id)
    if node is None or not node.enabled or node.pinned or address(node) != expected_address:
        raise ReviewRefused('node changed')
    observed = session.get(NodeObserved, node_id)
    if observed is not None and observed.quarantine_node_revision is not None:
        raise ReviewRefused('node revision quarantined')
    desired = current_state(session, node_id, crypto)
    if desired['revision'] != revision or checksum_state(desired) != checksum:
        raise ReviewRefused('desired state changed')
    return node


def check_connection(connection, receipt, identity):
    if receipt is None or not connection.diagnostic_connection_current() or connection.verified_identity_receipt() != receipt or canonical(connection.diagnostic_identity()) != identity:
        raise ReviewRefused('SSH identity or connection changed')


async def preview(session, node_id, actor, transport, crypto, store):
    async with store.node_lock(node_id):
        node = session.get(Node, node_id)
        if node is None or not node.enabled or node.pinned:
            raise ReviewRefused('node unavailable')
        desired = copy.deepcopy(current_state(session, node_id, crypto))
        checksum = checksum_state(desired)
        location = address(node)
        async with transport.open(node) as connection:
            receipt = connection.verified_identity_receipt()
            identity = canonical(connection.diagnostic_identity())
            check_connection(connection, receipt, identity)
            if receipt.node_key != node_id or receipt.address != location[:5]:
                raise ReviewRefused('identity target mismatch')
            response = await connection.request('POST', '/v1/reviewed-plan', json=desired, timeout=30)
            response.raise_for_status()
            plan = response.json()
            if (plan.get('scope') != 'frozen_node_operations_v1' or
                    plan.get('desired_revision') != desired['revision'] or
                    not isinstance(plan.get('plan_id'), str) or len(plan['plan_id']) != 64 or
                    not isinstance(plan.get('interfaces'), list) or
                    not isinstance(plan.get('operations'), list)):
                raise ReviewRefused('unsupported agent contract')
            check_connection(connection, receipt, identity)
            check_node(session, node_id, location, checksum, desired['revision'], crypto)
            try:
                agent_expiry = datetime.fromisoformat(plan['expires_at'].replace('Z', '+00:00'))
                ttl = min(110.0, (agent_expiry - datetime.now(timezone.utc)).total_seconds())
            except (KeyError, TypeError, ValueError):
                raise ReviewRefused('invalid agent expiry') from None
            if ttl <= 0:
                raise ReviewRefused('agent plan expired')
            frozen = canonical(plan)
            ticket = store.issue(Review(str(actor), node_id, location, checksum, desired['revision'], receipt, identity, frozen, time.monotonic()+ttl))
            digest = hashlib.sha256(frozen.encode()).hexdigest()
            session.add(Event(kind='reconcile.review_created', subject=str(node_id), data={'actor': str(actor), 'revision': desired['revision'], 'plan_digest': digest}))
            session.commit()
            return {'review_token': ticket, 'plan_digest': digest, 'plan': plan, 'connection': json.loads(identity), 'expires_in': ttl}


async def execute(session, node_id, actor, token, plan_digest, transport_factory, crypto, store, *, session_factory=None):
    # Consume and validate local bindings before opening SSH. All failures burn it.
    record = store.consume(token, str(actor), node_id)
    async with node_writer(session_factory or session.get_bind(), node_id):
        if record.expires <= time.monotonic() or not secrets.compare_digest(hashlib.sha256(record.plan_json.encode()).hexdigest(), plan_digest):
            raise ReviewRefused('expired review or changed plan digest')
        node = check_node(session, node_id, record.address, record.desired_checksum, record.desired_revision, crypto)
        plan = json.loads(record.plan_json)
        data = {'actor': str(actor), 'revision': plan['desired_revision'],
                'plan_digest': hashlib.sha256(record.plan_json.encode()).hexdigest()}
        invalidate_bind_acks(session, node_id)
        session.add(Event(kind='reconcile.review_execution_started', subject=str(node_id), data=data))
        session.commit()
        request_started = False
        deadline = asyncio.get_running_loop().time() + EXECUTION_DEADLINE_SECONDS
        try:
            async with _deadline_transport(transport_factory(node).open(node), deadline) as connection:
                async with asyncio.timeout_at(deadline):
                    check_connection(connection, record.receipt, record.identity_json)
                    check_node(session, node_id, record.address, record.desired_checksum, record.desired_revision, crypto)
                    if record.expires <= time.monotonic():
                        raise ReviewRefused('review expired')
                    request_started = True
                    response = await connection.request('POST', '/v1/reviewed-execute', json={'plan_id': plan['plan_id']}, timeout=60)
                    if response.status_code == 409 and response.text == 'stale or unavailable plan; do not retry\n':
                        raise ReviewRefused('agent refused stale plan')
                    response.raise_for_status()
                    try:
                        check_connection(connection, record.receipt, record.identity_json)
                    except ReviewRefused as exc:
                        raise RuntimeError('connection changed after execution') from exc
        except ReviewRefused:
            raise
        except Exception:
            if not request_started:
                raise ReviewRefused('connection unavailable before execution') from None
            session.add(Event(kind='reconcile.review_execution_uncertain', subject=str(node_id), data=data))
            session.commit()
            raise
        except BaseException:
            if request_started:
                session.add(Event(kind='reconcile.review_execution_uncertain', subject=str(node_id), data=data))
                session.commit()
            raise
        session.add(Event(kind='reconcile.review_execution_completed', subject=str(node_id), data=data))
        session.commit()
        return {'status': 'applied', 'revision': plan['desired_revision']}
