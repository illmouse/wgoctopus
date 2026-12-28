import os
import shutil

import pytest
import pytest_asyncio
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


@pytest.fixture
def approved_ssh_node(session):
    from sqlalchemy.orm import sessionmaker
    from wgoctopus_orch import node_identity
    from wgoctopus_orch.models import Node, NodeIdentity

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)

    def approve(node, host_key):
        with factory.begin() as db:
            if not isinstance(node, Node):
                node = Node(name='approved-test', ssh_host=node.ssh_host, ssh_port=node.ssh_port,
                            ssh_user=node.ssh_user, mgmt_mode='push', agent_token_enc='token',
                            ssh_password_enc=getattr(node, 'ssh_password_enc', None),
                            ssh_private_key_enc=getattr(node, 'ssh_private_key_enc', None))
                db.add(node)
                db.flush()
            text = node_identity.public_key(host_key.export_public_key())
            db.add(NodeIdentity(node_id=node.id, revision=1, trusted_host=node.ssh_host,
                                trusted_port=node.ssh_port, trusted_key=text,
                                observed_host=node.ssh_host, observed_port=node.ssh_port,
                                observed_key=text))
        return factory, node

    return approve


class LockProcess:
    def __init__(self):
        self.stdout = self
        self.closed = False

    async def readline(self):
        return b'wgoctopus-lock-ready\n'

    def close(self):
        self.closed = True

    async def wait_closed(self):
        assert self.closed


class LockConnection:
    async def create_process(self, command, *, encoding):
        assert command.startswith('sudo -n flock -x ')
        assert encoding is None
        return LockProcess()
