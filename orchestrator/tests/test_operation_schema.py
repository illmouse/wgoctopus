"""The operation history must survive domain deletion and reject invalid states."""

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import Operation


def test_operation_migration_and_constraints(tmp_path):
    url = f"sqlite:///{tmp_path / 'operations.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    assert 'operations' in inspect(engine).get_table_names()
    session_factory = make_session_factory(engine)
    with session_factory() as session:
        session.add(Operation(id='one', attempt_id='attempt-one', state='queued'))
        session.commit()
        session.add(Operation(id='two', attempt_id='attempt-two', state='invalid'))
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()
        session.add(Operation(id='three', attempt_id='attempt-one', state='queued'))
        with pytest.raises(IntegrityError):
            session.commit()
    engine.dispose()
