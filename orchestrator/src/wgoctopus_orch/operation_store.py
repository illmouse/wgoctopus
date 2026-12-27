"""Transactional primitives for durable operation state.

These primitives do not manage tasks or establish process ownership.
"""

import uuid

from sqlalchemy import update

from .models import Operation, now_utc


class OperationConflict(RuntimeError):
    """A transition lost a race or the operation does not exist."""


# Interruption is a recovery decision, not a local execution outcome.
_TRANSITIONS = {
    'queued': frozenset({'running', 'cancelled', 'failed', 'interrupted'}),
    'running': frozenset({'cancelling', 'succeeded', 'failed', 'cancelled', 'interrupted'}),
    'cancelling': frozenset({'succeeded', 'failed', 'cancelled', 'interrupted'}),
}


def register_operation(session, operation_id=None):
    """Stage a new operation in the caller's transaction; do not start work."""
    operation = Operation(
        id=operation_id or str(uuid.uuid4()),
        attempt_id=str(uuid.uuid4()),
        state='queued',
    )
    session.add(operation)
    session.flush()
    return operation


def transition_operation(session, operation_id, attempt_id, source, target, *, result=None, error=None):
    """Conditionally change exactly one attempt in the caller's transaction."""
    if target not in _TRANSITIONS.get(source, ()):
        raise ValueError(f'invalid operation transition: {source} -> {target}')
    values = {'state': target, 'updated_at': now_utc()}
    if target == 'interrupted':
        values['previous_state'] = source
    if target == 'succeeded':
        values['result'] = result
    if target == 'failed':
        values['error'] = error
    changed = session.execute(
        update(Operation)
        .where(Operation.id == operation_id, Operation.attempt_id == attempt_id, Operation.state == source)
        .values(**values)
    )
    if changed.rowcount != 1:
        raise OperationConflict(f'operation {operation_id} no longer matches expected attempt and state')
