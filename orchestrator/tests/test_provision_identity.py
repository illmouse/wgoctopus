import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import asyncssh
import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import node_identity, provision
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
