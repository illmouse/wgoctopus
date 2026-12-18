import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import asyncssh
import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import node_identity, provision, ssh_identity
from wgoctopus_orch.models import Node, NodeIdentity


@pytest.fixture
def approved(session):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    host_key = asyncssh.generate_private_key('ssh-ed25519')
    public = node_identity.public_key(host_key.export_public_key())
    with factory.begin() as s:
        node = Node(name='identity-test', ssh_host='127.0.0.1', ssh_port=22,
                    ssh_user='bootstrap', mgmt_mode='push', agent_token_enc='token')
        s.add(node)
        s.flush()
        s.add(NodeIdentity(node_id=node.id, revision=1, trusted_host=node.ssh_host,
                           trusted_port=22, trusted_key=public, observed_host=node.ssh_host,
                           observed_port=22, observed_key=public))
    return factory, node, host_key


@pytest.mark.parametrize('case', ['unapproved', 'dns', 'no_factory'])
def test_rejected_before_credentials_or_network(approved, monkeypatch, case):
    factory, node, _ = approved
    if case == 'unapproved':
        with factory.begin() as s:
            s.get(NodeIdentity, node.id).observed_key = None
    elif case == 'dns':
        with factory.begin() as s:
            s.get(Node, node.id).ssh_host = 'example.com'
        node.ssh_host = 'example.com'
    else:
        factory = None
    resolve = Mock()
    connect = AsyncMock()
    monkeypatch.setattr(provision.ssh_keys, 'resolve_client_key', resolve)
    monkeypatch.setattr(asyncssh, 'connect', connect)
    with pytest.raises(ValueError):
        asyncio.run(provision.open_executor(node, None, object(), factory))
    resolve.assert_not_called()
    connect.assert_not_called()


@pytest.mark.parametrize('policy', ['mixed', 'keyonly'])
def test_pins_key_and_preserves_auth(approved, monkeypatch, policy):
    factory, node, host_key = approved
    client_key = asyncssh.generate_private_key('ssh-ed25519')
    node.ssh_password_enc = 'encrypted'
    crypto = SimpleNamespace(decrypt=lambda _: 'password')
    monkeypatch.setattr(provision.ssh_keys, 'resolve_client_key', lambda *_: SimpleNamespace(key=client_key))
    connection = Mock()
    connection.wait_closed = AsyncMock()

    async def connect(**options):
        assert options['known_hosts'] == ([asyncssh.import_public_key(host_key.export_public_key())], [], [])
        assert options['client_keys'] == [client_key]
        assert options['password'] == (None if policy == 'keyonly' else 'password')
        if policy == 'keyonly':
            assert options['preferred_auth'] == 'publickey'
            assert options['password_auth'] is False
        return connection

    monkeypatch.setattr(asyncssh, 'connect', connect)
    executor = asyncio.run(provision.open_executor(
        node, SimpleNamespace(ssh_connect_timeout=5), crypto, factory, bootstrap_auth_policy=policy))
    assert executor.bootstrap_auth_policy == policy
    asyncio.run(executor.close())
    connection.close.assert_called_once()
    connection.wait_closed.assert_awaited_once()


def test_approval_change_aborts_connection(approved, monkeypatch):
    factory, node, _ = approved
    client_key = asyncssh.generate_private_key('ssh-ed25519')
    monkeypatch.setattr(provision.ssh_keys, 'resolve_client_key', lambda *_: SimpleNamespace(key=client_key))
    connection = Mock()

    async def connect(**options):
        with factory.begin() as s:
            s.get(NodeIdentity, node.id).revision += 1
        return connection

    monkeypatch.setattr(asyncssh, 'connect', connect)
    with pytest.raises(ValueError, match='changed during connection'):
        asyncio.run(provision.open_executor(node, SimpleNamespace(ssh_connect_timeout=5), object(), factory))
    connection.abort.assert_called_once()


def command_connection():
    connection = Mock()
    process = Mock()
    process.wait = AsyncMock(return_value=SimpleNamespace(stdout=b'ok', stderr=b'', exit_status=0))
    connection.create_process = AsyncMock(return_value=process)
    return connection


def test_run_with_current_approval(approved):
    factory, node, _ = approved
    approval = ssh_identity.load_approved_identity(factory, node)
    connection = command_connection()
    executor = provision.SshExecutor(connection, session_factory=factory, node=node, approval=approval)
    result = asyncio.run(executor.run('true'))
    assert (result.rc, result.out, result.err) == (0, 'ok', '')
    connection.create_process.assert_awaited_once_with('true', encoding=None)
    connection.abort.assert_not_called()


@pytest.mark.parametrize('change', ['revision', 'host', 'port', 'observed'])
def test_run_rejects_stale_approval(approved, change):
    factory, node, _ = approved
    approval = ssh_identity.load_approved_identity(factory, node)
    connection = command_connection()
    executor = provision.SshExecutor(connection, session_factory=factory, node=node, approval=approval)
    with factory.begin() as s:
        identity = s.get(NodeIdentity, node.id)
        current = s.get(Node, node.id)
        if change == 'revision':
            identity.revision += 1
        elif change == 'host':
            current.ssh_host = '127.0.0.2'
        elif change == 'port':
            current.ssh_port = 2222
        else:
            identity.observed_key = None
    with pytest.raises(provision.ProvisionError):
        asyncio.run(executor.run('true'))
    connection.abort.assert_called_once()
    connection.create_process.assert_not_awaited()


@pytest.mark.parametrize('missing', ['factory', 'node', 'approval'])
def test_run_rejects_missing_context(approved, missing):
    factory, node, _ = approved
    context = {'session_factory': factory, 'node': node,
               'approval': ssh_identity.load_approved_identity(factory, node)}
    context[{'factory': 'session_factory', 'node': 'node', 'approval': 'approval'}[missing]] = None
    connection = command_connection()
    executor = provision.SshExecutor(connection, **context)
    with pytest.raises(provision.ProvisionError):
        asyncio.run(executor.run('true'))
    connection.abort.assert_called_once()
    connection.create_process.assert_not_awaited()


def test_open_executor_keeps_handshake_approval(approved, monkeypatch):
    factory, node, _ = approved
    client_key = asyncssh.generate_private_key('ssh-ed25519')
    monkeypatch.setattr(provision.ssh_keys, 'resolve_client_key', lambda *_: SimpleNamespace(key=client_key))
    connection = command_connection()
    captured = []

    async def connect(factory_arg, node_arg, approval, **kwargs):
        captured.append(approval)
        return connection

    monkeypatch.setattr(ssh_identity, 'connect_approved', connect)
    executor = asyncio.run(provision.open_executor(node, SimpleNamespace(ssh_connect_timeout=5), object(), factory))
    assert executor.approval is captured[0]
    with factory.begin() as s:
        s.get(NodeIdentity, node.id).revision += 1
    with pytest.raises(provision.ProvisionError):
        asyncio.run(executor.run('true'))
    connection.abort.assert_called_once()
    connection.create_process.assert_not_awaited()


@pytest.mark.parametrize('change', ['missing', 'revision', 'id', 'host', 'port'])
def test_management_rejects_context_before_credentials(approved, monkeypatch, change):
    factory, node, _ = approved
    approval = ssh_identity.load_approved_identity(factory, node)
    management = SimpleNamespace(id=node.id, ssh_host=node.ssh_host, ssh_port=node.ssh_port,
                                 ssh_user='manager', ssh_private_key_enc='encrypted')
    decrypt = Mock()
    connect = AsyncMock()
    monkeypatch.setattr(asyncssh, 'connect', connect)
    if change == 'missing':
        approval = None
    elif change == 'revision':
        with factory.begin() as s:
            s.get(NodeIdentity, node.id).revision += 1
    elif change == 'id':
        management.id += 1
    elif change == 'host':
        management.ssh_host = '127.0.0.2'
    else:
        management.ssh_port += 1
    executor = provision.SshExecutor(None, crypto=SimpleNamespace(decrypt=decrypt),
                                     session_factory=factory, node=node, approval=approval)
    with pytest.raises(provision.ProvisionError):
        asyncio.run(executor.verify_management(management, SimpleNamespace(ssh_connect_timeout=5)))
    decrypt.assert_not_called()
    connect.assert_not_called()


def test_management_success_closes_connection(approved, monkeypatch):
    factory, node, host_key = approved
    approval = ssh_identity.load_approved_identity(factory, node)
    key = asyncssh.generate_private_key('ssh-ed25519')
    management = SimpleNamespace(id=node.id, ssh_host=node.ssh_host, ssh_port=node.ssh_port,
                                 ssh_user='manager', ssh_private_key_enc=key.export_private_key())
    connection = Mock()
    connection.run = AsyncMock(return_value=SimpleNamespace(exit_status=0))
    connection.wait_closed = AsyncMock()
    async def connect(**options):
        assert options['known_hosts'] == ([asyncssh.import_public_key(host_key.export_public_key())], [], [])
        assert options['username'] == 'manager'
        assert options['client_keys'][0].get_fingerprint() == key.get_fingerprint()
        return connection
    monkeypatch.setattr(asyncssh, 'connect', connect)
    executor = provision.SshExecutor(None, crypto=SimpleNamespace(decrypt=lambda value: value),
                                     session_factory=factory, node=node, approval=approval)
    asyncio.run(executor.verify_management(management, SimpleNamespace(ssh_connect_timeout=5)))
    connection.close.assert_called_once()
    connection.wait_closed.assert_awaited_once()
