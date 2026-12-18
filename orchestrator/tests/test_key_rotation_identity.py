import asyncio
from types import SimpleNamespace

import asyncssh
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import key_rotation, node_identity, ssh_identity
from wgoctopus_orch.models import Base, Node, NodeIdentity


@pytest.fixture
def rotation(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'rotation.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    old_key = asyncssh.generate_private_key('ssh-ed25519').export_private_key().decode()
    host_key = node_identity.public_key(asyncssh.generate_private_key('ssh-ed25519').export_public_key())
    with factory.begin() as session:
        session.add(Node(id=2, name='node', ssh_host='2001:0db8::1', ssh_port=2222,
                         ssh_user='root', mgmt_mode='ssh', agent_token_enc='x',
                         ssh_private_key_enc=old_key, agent_port=51820))
        session.add(NodeIdentity(node_id=2, revision=4, trusted_host='2001:db8::1',
                                 trusted_port=2222, trusted_key=host_key, observed_host='2001:db8::1',
                                 observed_port=2222, observed_key=host_key))
    yield factory, host_key
    engine.dispose()


class Connection:
    def __init__(self, status=0):
        self.status = status
        self.closed = False
        self.waited = False

    async def run(self, command, check):
        assert command == 'id -u'
        return SimpleNamespace(exit_status=self.status)

    def close(self):
        self.closed = True

    async def wait_closed(self):
        self.waited = True


@pytest.mark.parametrize('status', [0, 1])
def test_verification_pins_identity_and_closes(rotation, monkeypatch, status):
    factory, host_key = rotation
    node = asyncio.run(key_rotation._snapshot(factory, 2))
    approval = ssh_identity.load_approved_identity(factory, node)
    private = asyncssh.generate_private_key('ssh-ed25519').export_private_key().decode()
    connection = Connection(status)

    async def connect(**kwargs):
        assert kwargs['host'] == '2001:db8::1'
        assert kwargs['port'] == 2222
        assert kwargs['known_hosts'] == ([asyncssh.import_public_key(host_key)], [], [])
        assert kwargs['config'] is None
        assert kwargs['username'] == 'root'
        assert kwargs['client_keys'] == [asyncssh.import_private_key(private)]
        return connection

    monkeypatch.setattr(asyncssh, 'connect', connect)
    async def verify():
        await key_rotation._verify_new_key(node, SimpleNamespace(ssh_connect_timeout=5),
                                           private, factory, approval)
    if status:
        with pytest.raises(key_rotation.KeyRotationError, match='verify_failed'):
            asyncio.run(verify())
    else:
        asyncio.run(verify())
    assert connection.closed and connection.waited


@pytest.mark.parametrize('change', ['unapproved', 'revision'])
def test_verification_rejects_stale_approval_without_connect(rotation, monkeypatch, change):
    factory, _ = rotation
    node = asyncio.run(key_rotation._snapshot(factory, 2))
    approval = ssh_identity.load_approved_identity(factory, node)
    with factory.begin() as session:
        identity = session.get(NodeIdentity, 2)
        if change == 'unapproved':
            identity.observed_key = None
        else:
            identity.revision += 1

    async def connect(**kwargs):
        pytest.fail('verification must not connect')

    monkeypatch.setattr(asyncssh, 'connect', connect)
    private = asyncssh.generate_private_key('ssh-ed25519').export_private_key().decode()
    with pytest.raises(key_rotation.KeyRotationError, match='verify_failed'):
        asyncio.run(key_rotation._verify_new_key(
            node, SimpleNamespace(ssh_connect_timeout=5), private, factory, approval))


def test_rotation_rejects_revision_change_and_rolls_back(rotation, monkeypatch):
    factory, _ = rotation
    commands = []

    class Executor:
        async def run(self, command, **kwargs):
            commands.append(command)
            if len(commands) == 1:
                with factory.begin() as session:
                    session.get(NodeIdentity, 2).revision += 1

        async def close(self):
            commands.append('closed')

    async def open_executor(*args):
        return Executor()

    async def connect(**kwargs):
        pytest.fail('verification must not connect')

    monkeypatch.setattr(key_rotation, 'open_executor', open_executor)
    monkeypatch.setattr(asyncssh, 'connect', connect)
    crypto = SimpleNamespace(decrypt=lambda value: value)
    with factory() as session:
        old_key = session.get(Node, 2).ssh_private_key_enc
    with pytest.raises(key_rotation.KeyRotationError, match='verify_failed'):
        asyncio.run(key_rotation.rotate_node_ssh_key(
            2, SimpleNamespace(ssh_connect_timeout=5), crypto, factory))
    assert len(commands) == 3 and commands[-1] == 'closed'
    with factory() as session:
        assert session.get(Node, 2).ssh_private_key_enc == old_key


def test_unapproved_rotation_stops_before_remote_change(rotation, monkeypatch):
    factory, _ = rotation
    with factory.begin() as session:
        session.get(NodeIdentity, 2).observed_key = None

    async def open_executor(*args):
        pytest.fail('rotation must not open an executor')

    monkeypatch.setattr(key_rotation, 'open_executor', open_executor)
    with pytest.raises(key_rotation.KeyRotationError, match='verify_failed'):
        asyncio.run(key_rotation.rotate_node_ssh_key(2, None, None, factory))


@pytest.mark.parametrize('change', [
    'revision', 'trusted_key', 'observed_key', 'ssh_host', 'ssh_port',
    'ssh_user', 'ssh_password_enc', 'ssh_private_key_enc', 'ssh_public_key',
    'ssh_key_id', 'agent_port', 'none',
])
def test_commit_checks_verified_context(rotation, monkeypatch, change):
    factory, _ = rotation
    commands = []
    replacement = 'newer-value'

    class Executor:
        async def run(self, command, **kwargs):
            commands.append(command)

        async def close(self):
            pass

    async def open_executor(*args):
        return Executor()

    async def verify(*args):
        if change == 'none':
            return
        with factory.begin() as session:
            if change in ('revision', 'trusted_key', 'observed_key'):
                identity = session.get(NodeIdentity, 2)
                setattr(identity, change, identity.revision + 1 if change == 'revision' else replacement)
            else:
                node = session.get(Node, 2)
                setattr(node, change, 2223 if change == 'ssh_port' else
                        51821 if change == 'agent_port' else replacement)

    monkeypatch.setattr(key_rotation, 'open_executor', open_executor)
    monkeypatch.setattr(key_rotation, '_verify_new_key', verify)
    crypto = SimpleNamespace(decrypt=lambda value: value, encrypt=lambda value: value)
    with factory() as session:
        original = session.get(Node, 2).ssh_private_key_enc
    if change == 'none':
        result = asyncio.run(key_rotation.rotate_node_ssh_key(2, None, crypto, factory))
        assert result['old_key_removed']
        assert len(commands) == 2
        with factory() as session:
            assert session.get(Node, 2).ssh_private_key_enc != original
    else:
        with pytest.raises(key_rotation.KeyRotationError, match='context_changed'):
            asyncio.run(key_rotation.rotate_node_ssh_key(2, None, crypto, factory))
        assert len(commands) == 1
        with factory() as session:
            node = session.get(Node, 2)
            assert node.ssh_private_key_enc == (replacement if change == 'ssh_private_key_enc' else original)
            if change not in ('revision', 'trusted_key', 'observed_key'):
                assert getattr(node, change) == (2223 if change == 'ssh_port' else
                                                  51821 if change == 'agent_port' else replacement)


def test_interleaved_rotations_preserve_winner(rotation, monkeypatch):
    factory, _ = rotation
    commands = []
    entered = asyncio.Event()
    resume = asyncio.Event()
    verifications = 0

    class Executor:
        def __init__(self):
            self.commands = []
            commands.append(self.commands)

        async def run(self, command, **kwargs):
            self.commands.append(command)

        async def close(self):
            pass

    async def open_executor(*args):
        return Executor()

    async def verify(*args):
        nonlocal verifications
        verifications += 1
        if verifications == 1:
            entered.set()
            await resume.wait()

    monkeypatch.setattr(key_rotation, 'open_executor', open_executor)
    monkeypatch.setattr(key_rotation, '_verify_new_key', verify)
    crypto = SimpleNamespace(decrypt=lambda value: value, encrypt=lambda value: value)

    async def run():
        first = asyncio.create_task(key_rotation.rotate_node_ssh_key(2, None, crypto, factory))
        await entered.wait()
        await key_rotation.rotate_node_ssh_key(2, None, crypto, factory)
        with factory() as session:
            winner = session.get(Node, 2).ssh_private_key_enc
        resume.set()
        with pytest.raises(key_rotation.KeyRotationError, match='context_changed'):
            await first
        with factory() as session:
            assert session.get(Node, 2).ssh_private_key_enc == winner

    asyncio.run(run())
    assert [len(item) for item in commands] == [1, 2]
