"""Process-local, non-executable approval lifecycle for a future trusted planner.

Only trusted server code may construct the completeness and identity assertions.
They are not proofs themselves; current device diagnostics do not provide them.
The caller must re-observe every binding immediately before consumption and must
provide its own atomic compare-and-apply protection against subsequent changes.
"""

import json
import secrets
import threading
import time
from dataclasses import dataclass, field


class ApprovalRefused(ValueError):
    """The approval cannot be issued or consumed."""


@dataclass(frozen=True)
class ApprovalBindings:
    actor_id: str
    node_id: int
    desired_revision: int
    desired_checksum: str
    identity: str
    address: str
    observed_state_token: str
    plan_token: str


@dataclass(frozen=True)
class AuthoritativePlan:
    # Assertions by the trusted server-side planner, never client input.
    complete: bool
    authoritative: bool
    operations: object


@dataclass(frozen=True)
class VerifiedIdentity:
    # Assertion by trusted connection verification, never client input.
    verified: bool
    identity: str
    address: str


@dataclass(frozen=True)
class ApprovedPlan:
    bindings: ApprovalBindings
    # Canonical JSON bytes cannot be mutated through the caller's original objects.
    operations_json: bytes = field(repr=False)


@dataclass(frozen=True)
class _Record:
    plan: ApprovedPlan
    expires_at: float


def _valid_bindings(bindings):
    if type(bindings) is not ApprovalBindings:
        return False
    if (type(bindings.node_id) is not int or bindings.node_id <= 0 or
            type(bindings.desired_revision) is not int or bindings.desired_revision <= 0):
        return False
    return all(type(value) is str and bool(value.strip()) for value in (
        bindings.actor_id, bindings.desired_checksum, bindings.identity, bindings.address,
        bindings.observed_state_token, bindings.plan_token))


class DangerousApprovalStore:
    """Bounded one-use approvals; process restart invalidates all records."""

    def __init__(self, *, ttl_seconds=120, capacity=256):
        if (type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 300 or
                type(capacity) is not int or not 1 <= capacity <= 4096):
            raise ValueError('invalid approval store limits')
        self._ttl_seconds = ttl_seconds
        self._capacity = capacity
        self._records = {}
        self._lock = threading.Lock()

    def issue(self, bindings, plan, identity):
        """Freeze a trusted complete plan and bind it to verified context."""
        if (not _valid_bindings(bindings) or type(plan) is not AuthoritativePlan or
                plan.complete is not True or plan.authoritative is not True or
                type(identity) is not VerifiedIdentity or identity.verified is not True or
                identity.identity != bindings.identity or identity.address != bindings.address or
                type(plan.operations) is not list):
            raise ApprovalRefused('complete authoritative plan and verified identity required')
        try:
            payload = json.dumps(plan.operations, sort_keys=True, separators=(',', ':'),
                                 allow_nan=False, ensure_ascii=True).encode('ascii')
        except (TypeError, ValueError, RecursionError, UnicodeError):
            raise ApprovalRefused('invalid plan') from None
        if len(payload) > 1024 * 1024:
            raise ApprovalRefused('plan too large')
        frozen = ApprovedPlan(bindings, payload)
        with self._lock:
            now = time.monotonic()
            self._records = {key: record for key, record in self._records.items()
                             if record.expires_at > now}
            if len(self._records) >= self._capacity:
                raise ApprovalRefused('approval capacity exhausted')
            token = secrets.token_urlsafe(32)
            while token in self._records:
                token = secrets.token_urlsafe(32)
            self._records[token] = _Record(frozen, now + self._ttl_seconds)
        return token

    def consume(self, token, bindings):
        """Invalidate first, then return the stored plan only on an exact match."""
        if type(token) is not str or not token:
            raise ApprovalRefused('approval unavailable')
        with self._lock:
            record = self._records.pop(token, None)
            if (record is None or record.expires_at <= time.monotonic() or
                    not _valid_bindings(bindings) or record.plan.bindings != bindings):
                raise ApprovalRefused('approval unavailable or stale')
            return record.plan

    def invalidate(self, token):
        """Revoke a token, including one whose context has changed."""
        if type(token) is not str or not token:
            raise ApprovalRefused('approval unavailable')
        with self._lock:
            self._records.pop(token, None)
