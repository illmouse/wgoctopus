import os
import shutil

import pytest
import pytest_asyncio
from api_helpers import api_client  # noqa: F401
from cryptography.fernet import Fernet
from fake_agent import FakeAgent

from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head

os.environ.setdefault("USER", "tester")


@pytest.fixture(scope="session", autouse=True)
def _migrated_template_db(tmp_path_factory):
    """Run the full migration chain once; later `upgrade head` on a missing file copies the result."""
    from alembic import command

    real_upgrade = command.upgrade
    template = tmp_path_factory.mktemp("tpl") / "template.db"

    def upgrade(config, revision, *args, **kwargs):
        url = config.get_main_option("sqlalchemy.url") or ""
        prefix = "sqlite:///"
        target = url[len(prefix):] if url.startswith(prefix) else None
        if revision != "head" or not target or target == ":memory:" or os.path.exists(target):
            return real_upgrade(config, revision, *args, **kwargs)
        if not template.exists():
            config.set_main_option("sqlalchemy.url", f"{prefix}{template}")
            real_upgrade(config, "head")
            config.set_main_option("sqlalchemy.url", url)
        shutil.copyfile(template, target)

    command.upgrade = upgrade
    yield
    command.upgrade = real_upgrade


@pytest.fixture
def api(request):
    return request.getfixturevalue("api_client")


@pytest_asyncio.fixture
async def fake_agent_factory():
    agents = []

    async def create(count=1, *, delay=0):
        started = []
        for _ in range(count):
            agent = FakeAgent(delay=delay)
            await agent.start()
            agents.append(agent)
            started.append(agent)
        return started

    yield create
    for agent in agents:
        await agent.stop()


@pytest.fixture
def master_key():
    return Fernet.generate_key()


@pytest.fixture
def crypto(master_key):
    return Crypto(master_key)


@pytest.fixture
def session(tmp_path):
    url = f"sqlite:///{tmp_path / 'test.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    with engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert connection.exec_driver_sql("PRAGMA journal_mode").scalar().lower() == "wal"
    factory = make_session_factory(engine)
    with factory() as db:
        yield db
    engine.dispose()
