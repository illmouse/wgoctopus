import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock, Mock

import asyncssh
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import node_identity, ssh_pool
from wgoctopus_orch.models import Base, Node, NodeIdentity


@pytest.fixture
def setup_pool(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'pool.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    key = asyncssh.generate_private_key('ssh-ed25519')
    text = node_identity.public_key(key.export_public_key())
    with factory.begin() as session:
        session.add(Node(id=1, name='node', ssh_host='192.0.2.1', ssh_port=22,
                         ssh_user='root', mgmt_mode='ssh', agent_token_enc='x',
                         ssh_password_enc='encrypted'))
        session.add(NodeIdentity(node_id=1, revision=1, trusted_host='192.0.2.1',
                                 trusted_port=22, trusted_key=text, observed_host='192.0.2.1',
                                 observed_port=22, observed_key=text))
    with factory() as session:
        node = session.get(Node, 1)
    crypto = Mock()
    crypto.decrypt.return_value = 'password'
    pool = ssh_pool.SshPool(crypto=crypto, session_factory=factory, backoff_min=0)
    monkeypatch.setattr(ssh_pool.ssh_keys, 'resolve_client_key', lambda *args: None)
    listener = Mock()
    listener.get_port.return_value = 1234
    conn = Mock()
    conn.is_closed.return_value = False
    conn.wait_closed = AsyncMock()
    conn.forward_local_port = AsyncMock(return_value=listener)
    connect = AsyncMock(return_value=conn)
    monkeypatch.setattr(ssh_pool.asyncssh, 'connect', connect)
    yield factory, node, pool, key, connect, conn
    engine.dispose()


def test_unapproved_and_dns_never_connect(setup_pool):
    factory, node, pool, _, connect, _ = setup_pool
    with factory.begin() as session:
        session.get(NodeIdentity, 1).observed_key = None
    with pytest.raises(ValueError):
        asyncio.run(pool.acquire(node))
    with factory.begin() as session:
        session.get(Node, 1).ssh_host = 'example.com'
    node.ssh_host = 'example.com'
    with pytest.raises(ValueError):
        asyncio.run(pool.acquire(node))
    connect.assert_not_awaited()


@pytest.mark.parametrize('tofu', [True, False])
def test_approved_key_strict_and_tofu_irrelevant(setup_pool, tofu):
    _, node, pool, key, connect, _ = setup_pool
    pool.settings = replace(pool.settings, ssh_tofu=tofu)
    asyncio.run(pool.acquire(node))
    kwargs = connect.await_args.kwargs
    assert kwargs['known_hosts'] == ([asyncssh.import_public_key(key.export_public_key())], [], [])
    assert kwargs['config'] is None
    assert kwargs['x509_trusted_certs'] is None
    assert kwargs['x509_trusted_cert_paths'] == []
    assert kwargs['gss_kex'] is False


@pytest.mark.parametrize('field,value', [('revision', 2), ('ssh_host', '192.0.2.2'), ('ssh_port', 2222)])
def test_cached_identity_changes_are_not_reused(setup_pool, field, value):
    factory, node, pool, _, connect, conn = setup_pool

    async def run():
        first = await pool.acquire(node)
        with factory.begin() as session:
            if field == 'revision':
                session.get(NodeIdentity, 1).revision = value
            else:
                setattr(session.get(Node, 1), field, value)
                setattr(node, field, value)
                identity = session.get(NodeIdentity, 1)
                setattr(identity, 'trusted_host' if field == 'ssh_host' else 'trusted_port', value)
                setattr(identity, 'observed_host' if field == 'ssh_host' else 'observed_port', value)
        second = await pool.acquire(node)
        assert first is not second
        assert connect.await_count == 2
        conn.close.assert_called()

    asyncio.run(run())


def test_unknown_key_is_recorded_and_blocks_cached_use(setup_pool):
    factory, node, pool, _, connect, _ = setup_pool
    unknown = asyncssh.generate_private_key('ssh-ed25519')

    async def fail(*args, **kwargs):
        assert not kwargs['client_factory']().validate_host_public_key('', '', 22, unknown)
        raise OSError('host key rejected')

    connect.side_effect = fail
    with pytest.raises(ssh_pool.ssh_identity.IdentityFailure, match='differs'):
        asyncio.run(pool.acquire(node))
    with factory() as session:
        identity = session.get(NodeIdentity, 1)
        assert identity.observed_key == node_identity.public_key(unknown.export_public_key())
        assert identity.revision == 2
    with pytest.raises(ValueError):
        asyncio.run(pool.acquire(node))
    assert connect.await_count == 1


def test_approval_changed_during_connect_closes_connection(setup_pool):
    factory, node, pool, _, connect, conn = setup_pool

    async def change(*args, **kwargs):
        with factory.begin() as session:
            session.get(NodeIdentity, 1).revision += 1
        return conn

    connect.side_effect = change
    with pytest.raises(ValueError):
        asyncio.run(pool.acquire(node))
    conn.abort.assert_called_once()
    assert not pool._entries


def test_approved_connection_produces_verified_receipt(setup_pool):
    _, node, pool, key, _, conn = setup_pool
    public_key = asyncssh.import_public_key(key.export_public_key())
    conn.get_server_host_key.return_value = public_key
    conn.get_extra_info.return_value = ('192.0.2.1', 22)
    entry = asyncio.run(pool.acquire(node))
    receipt = entry.identity_receipt
    assert isinstance(receipt, ssh_pool.VerifiedSshReceipt)
    assert receipt.node_key == node.id
    assert receipt.address == (node.ssh_host, node.ssh_port, node.ssh_user, node.agent_port, node.mgmt_mode)
    assert receipt.peer_address == ('192.0.2.1', 22)
    assert receipt.host_key_fingerprint == public_key.get_fingerprint()
    assert receipt.generation


def test_revoked_approval_drops_cached_connection(setup_pool):
    factory, node, pool, _, connect, conn = setup_pool

    async def run():
        await pool.acquire(node)
        with factory.begin() as session:
            session.get(NodeIdentity, 1).observed_key = None
        with pytest.raises(ssh_pool.ssh_identity.IdentityFailure):
            await pool.acquire(node)
        conn.abort.assert_called_once()
        assert not pool._entries
        assert connect.await_count == 1

    asyncio.run(run())
