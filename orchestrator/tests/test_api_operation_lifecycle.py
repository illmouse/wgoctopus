import asyncio

import pytest

from wgoctopus_orch import api, ownership
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base
from wgoctopus_orch.operation_lifecycle import open_manager


@pytest.fixture
def sessions(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'api.db'}")
    Base.metadata.create_all(engine)
    yield make_session_factory(engine)
    engine.dispose()


@pytest.mark.asyncio
async def test_lifespan_owns_manager_and_releases_it(sessions, crypto, monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    app = api.create_app(session_factory=sessions, crypto=crypto, migrate=False)
    async with app.router.lifespan_context(app):
        manager = app.state.operation_manager
        assert manager._loop is asyncio.get_running_loop()
        with pytest.raises(ownership.OwnershipBusy):
            await open_manager(sessions)
    successor = await open_manager(sessions)
    await successor.shutdown()


@pytest.mark.asyncio
async def test_lifespan_releases_manager_after_startup_failure(sessions, crypto, monkeypatch):
    def fail(_session):
        raise RuntimeError('startup failure')

    monkeypatch.setattr(api.users, 'ensure_system_user', fail)
    app = api.create_app(session_factory=sessions, crypto=crypto, migrate=False)
    with pytest.raises(RuntimeError, match='startup failure'):
        async with app.router.lifespan_context(app):
            pytest.fail('startup should fail')
    successor = await open_manager(sessions)
    await successor.shutdown()
