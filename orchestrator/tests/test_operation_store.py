import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, Operation
from wgoctopus_orch.operation_store import (
    OperationConflict,
    register_operation,
    transition_operation,
)


@pytest.fixture
def sessions(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'operations.db'}")
    Base.metadata.create_all(engine)
    yield make_session_factory(engine)
    engine.dispose()


def test_transition_is_guarded_by_state_and_attempt(sessions):
    with sessions.begin() as session:
        operation = register_operation(session)
        operation_id, attempt_id = operation.id, operation.attempt_id
    with sessions.begin() as session:
        transition_operation(session, operation_id, attempt_id, 'queued', 'running')
    with pytest.raises(OperationConflict), sessions.begin() as session:
        transition_operation(session, operation_id, attempt_id, 'queued', 'cancelled')
    with pytest.raises(OperationConflict), sessions.begin() as session:
        transition_operation(session, operation_id, 'wrong', 'running', 'succeeded')
    with sessions.begin() as session:
        transition_operation(session, operation_id, attempt_id, 'running', 'succeeded', result={'ok': True})
    with sessions() as session:
        operation = session.get(Operation, operation_id)
        assert operation.state == 'succeeded'
        assert operation.result == {'ok': True}
    with pytest.raises(ValueError), sessions.begin() as session:
        transition_operation(session, operation_id, attempt_id, 'succeeded', 'running')


def test_interruption_preserves_previous_phase_and_rollback(sessions):
    with sessions.begin() as session:
        operation = register_operation(session)
        operation_id, attempt_id = operation.id, operation.attempt_id
    with pytest.raises(RuntimeError), sessions.begin() as session:
        transition_operation(session, operation_id, attempt_id, 'queued', 'interrupted')
        raise RuntimeError('rollback')
    with sessions.begin() as session:
        transition_operation(session, operation_id, attempt_id, 'queued', 'interrupted')
    with sessions() as session:
        operation = session.get(Operation, operation_id)
        assert operation.state == 'interrupted'
        assert operation.previous_state == 'queued'
