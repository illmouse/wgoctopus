import asyncssh
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import node_identity, ssh_identity
from wgoctopus_orch.models import Base, Node, NodeIdentity


@pytest.fixture
def approved(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'identity.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    key = node_identity.public_key(asyncssh.generate_private_key('ssh-ed25519').export_public_key())
    with factory.begin() as session:
        session.add(Node(id=2, name='node', ssh_host='2001:0db8::1', ssh_port=22,
                         ssh_user='root', mgmt_mode='ssh', agent_token_enc='x'))
        session.add(NodeIdentity(node_id=2, revision=4, trusted_host='2001:db8::1',
                                 trusted_port=22, trusted_key=key, observed_host='2001:db8::1',
                                 observed_port=22, observed_key=key))
    with factory() as session:
        node = session.get(Node, 2)
    yield factory, node, key
    engine.dispose()


def test_snapshot_is_immutable_and_ipv6_canonical(approved):
    factory, node, key = approved
    snapshot = ssh_identity.load_approved_identity(factory, node)
    assert snapshot == ssh_identity.ApprovedIdentitySnapshot(2, '2001:0db8::1', '2001:db8::1', 22, key, 4)
    with pytest.raises(AttributeError):
        snapshot.port = 23
    assert ssh_identity.recheck_approved_identity(factory, node, snapshot)


def test_missing_factory_or_node_id_rejected(approved):
    _, node, _ = approved
    with pytest.raises(ValueError):
        ssh_identity.load_approved_identity(None, node)
    node.id = None
    with pytest.raises(ValueError):
        ssh_identity.load_approved_identity(lambda: None, node)


def test_unapproved_or_dns_rejected(approved):
    factory, node, _ = approved
    with factory.begin() as session:
        session.get(NodeIdentity, 2).observed_key = None
    with pytest.raises(ValueError):
        ssh_identity.load_approved_identity(factory, node)
    node.ssh_host = 'example.com'
    with pytest.raises(ValueError):
        ssh_identity.load_approved_identity(factory, node)


@pytest.mark.parametrize('change', ['revision', 'host', 'port', 'key'])
def test_recheck_rejects_changed_approval(approved, change):
    factory, node, _ = approved
    snapshot = ssh_identity.load_approved_identity(factory, node)
    with factory.begin() as session:
        identity = session.get(NodeIdentity, 2)
        current = session.get(Node, 2)
        if change == 'revision':
            identity.revision += 1
        elif change == 'host':
            current.ssh_host = '2001:db8::2'
            identity.trusted_host = identity.observed_host = '2001:db8::2'
        elif change == 'port':
            current.ssh_port = 2222
            identity.trusted_port = identity.observed_port = 2222
        else:
            other = node_identity.public_key(asyncssh.generate_private_key('ssh-ed25519').export_public_key())
            identity.trusted_key = identity.observed_key = other
    assert not ssh_identity.recheck_approved_identity(factory, node, snapshot)


def test_known_hosts_exact_approved_key(approved):
    factory, node, _ = approved
    snapshot = ssh_identity.load_approved_identity(factory, node)
    assert ssh_identity.strict_known_hosts(snapshot) == ([asyncssh.import_public_key(snapshot.public_key)], [], [])


def test_connect_pins_approved_identity_and_options(approved, monkeypatch):
    import asyncio

    factory, node, key = approved
    snapshot = ssh_identity.load_approved_identity(factory, node)
    connection = object()

    async def connect(**kwargs):
        assert kwargs['host'] == '2001:db8::1'
        assert kwargs['port'] == 22
        assert kwargs['known_hosts'] == ([asyncssh.import_public_key(key)], [], [])
        assert kwargs['config'] is None
        assert kwargs['x509_trusted_certs'] is None
        assert kwargs['x509_trusted_cert_paths'] == []
        assert kwargs['gss_kex'] is False
        assert kwargs['username'] == 'alice'
        assert isinstance(kwargs['client_factory'](), asyncssh.SSHClient)
        return connection

    monkeypatch.setattr(asyncssh, 'connect', connect)
    assert asyncio.run(ssh_identity.connect_approved(factory, node, snapshot, username='alice')) is connection


@pytest.mark.parametrize('option', ['host', 'port', 'known_hosts', 'config', 'client_factory',
                                    'options', 'sock', 'tunnel', 'x509_trusted_certs',
                                    'x509_trusted_cert_paths', 'x509_purposes',
                                    'server_host_key_algs', 'gss_kex'])
def test_connect_rejects_protected_options(approved, monkeypatch, option):
    import asyncio
    from unittest.mock import AsyncMock

    factory, node, _ = approved
    snapshot = ssh_identity.load_approved_identity(factory, node)
    connect = AsyncMock()
    monkeypatch.setattr(asyncssh, 'connect', connect)
    with pytest.raises(ValueError, match='protected SSH options'):
        asyncio.run(ssh_identity.connect_approved(factory, node, snapshot, **{option: None}))
    connect.assert_not_called()


@pytest.mark.parametrize('change', ['missing', 'revision', 'unapproved'])
def test_connect_rejects_stale_or_missing_approval(approved, monkeypatch, change):
    import asyncio
    from unittest.mock import AsyncMock

    factory, node, _ = approved
    snapshot = ssh_identity.load_approved_identity(factory, node)
    if change == 'missing':
        snapshot = None
    else:
        with factory.begin() as session:
            identity = session.get(NodeIdentity, 2)
            if change == 'revision':
                identity.revision += 1
            else:
                identity.observed_key = None
    connect = AsyncMock()
    monkeypatch.setattr(asyncssh, 'connect', connect)
    with pytest.raises(ValueError, match='approved current'):
        asyncio.run(ssh_identity.connect_approved(factory, node, snapshot))
    connect.assert_not_called()


def test_connect_aborts_if_approval_changes(approved, monkeypatch):
    import asyncio
    from unittest.mock import Mock

    factory, node, _ = approved
    snapshot = ssh_identity.load_approved_identity(factory, node)
    connection = Mock()

    async def connect(**kwargs):
        with factory.begin() as session:
            session.get(NodeIdentity, 2).revision += 1
        return connection

    monkeypatch.setattr(asyncssh, 'connect', connect)
    with pytest.raises(ValueError, match='changed during connection'):
        asyncio.run(ssh_identity.connect_approved(factory, node, snapshot))
    connection.abort.assert_called_once()


@pytest.mark.parametrize('concurrent', [False, True])
def test_rejected_key_recorded_with_cas(approved, monkeypatch, concurrent):
    import asyncio

    factory, node, trusted = approved
    snapshot = ssh_identity.load_approved_identity(factory, node)
    rejected = asyncssh.generate_private_key('ssh-ed25519')
    newer = asyncssh.generate_private_key('ssh-ed25519')

    async def connect(**kwargs):
        client = kwargs['client_factory']()
        assert client.validate_host_public_key('host', 'addr', 22, rejected) is False
        if concurrent:
            with factory.begin() as session:
                node_identity.record_observation(session, 2, snapshot.raw_host, snapshot.port,
                                                 newer.export_public_key(), snapshot.revision)
        raise asyncssh.HostKeyNotVerifiable('rejected')

    monkeypatch.setattr(asyncssh, 'connect', connect)
    with pytest.raises(asyncssh.HostKeyNotVerifiable):
        asyncio.run(ssh_identity.connect_approved(factory, node, snapshot))
    with factory() as session:
        identity = session.get(NodeIdentity, 2)
        assert identity.trusted_key == trusted
        expected = newer if concurrent else rejected
        assert identity.observed_key == node_identity.public_key(expected.export_public_key())
        assert identity.revision == snapshot.revision + 1


def test_connect_aborts_if_recheck_is_cancelled(approved, monkeypatch):
    import asyncio
    from unittest.mock import Mock

    factory, node, _ = approved
    snapshot = ssh_identity.load_approved_identity(factory, node)
    connection = Mock()
    recheck = ssh_identity.recheck_approved_identity
    calls = 0

    def interrupted(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise asyncio.CancelledError
        return recheck(*args)

    async def connect(**kwargs):
        return connection

    monkeypatch.setattr(ssh_identity, 'recheck_approved_identity', interrupted)
    monkeypatch.setattr(asyncssh, 'connect', connect)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(ssh_identity.connect_approved(factory, node, snapshot))
    connection.abort.assert_called_once()


def test_asyncssh_resolves_strict_options_without_default_ca_paths(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh" / "crt").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    options = asyncssh.SSHClientConnectionOptions(
        config=None, x509_trusted_certs=None, x509_trusted_cert_paths=[], gss_kex=False)
    assert options.x509_trusted_certs is None
    assert options.x509_trusted_cert_paths == []
    assert options.gss_kex is False
    assert not any(b"x509" in alg for alg in options.signature_algs)


def test_session_loader_preserves_transaction_and_rollback(approved):
    factory, node, _ = approved
    expected = ssh_identity.load_approved_identity(factory, node)
    with factory() as session:
        session.connection().exec_driver_sql('BEGIN IMMEDIATE')
        current = session.get(Node, node.id)
        current.name = 'temporary'
        assert ssh_identity.load_approved_identity_in_session(session, current, expected) == expected
        assert session.in_transaction()
        assert session.get(Node, node.id).name == 'temporary'
        session.rollback()
        assert session.get(Node, node.id).name == 'node'


@pytest.mark.parametrize('change', ['revision', 'host', 'port', 'key', 'pending', 'node_id'])
def test_session_loader_rejects_mismatches(approved, change):
    from dataclasses import replace

    factory, node, _ = approved
    expected = ssh_identity.load_approved_identity(factory, node)
    with factory.begin() as session:
        identity = session.get(NodeIdentity, node.id)
        if change == 'revision':
            identity.revision += 1
        elif change == 'host':
            node.ssh_host = '2001:db8::2'
        elif change == 'port':
            node.ssh_port = 2222
        elif change == 'key':
            identity.trusted_key = identity.observed_key = node_identity.public_key(
                asyncssh.generate_private_key('ssh-ed25519').export_public_key())
        elif change == 'pending':
            identity.observed_key = None
        else:
            expected = replace(expected, node_id=3)
    with factory() as session:
        session.connection().exec_driver_sql('BEGIN IMMEDIATE')
        with pytest.raises(ValueError):
            ssh_identity.load_approved_identity_in_session(session, node, expected)


def test_session_loader_refreshes_stale_identity(approved):
    factory, node, _ = approved
    expected = ssh_identity.load_approved_identity(factory, node)
    with factory() as session:
        stale = session.get(NodeIdentity, node.id)
        session.commit()
        with factory.begin() as other:
            other.get(NodeIdentity, node.id).revision += 1
        session.connection().exec_driver_sql('BEGIN IMMEDIATE')
        with pytest.raises(ValueError):
            ssh_identity.load_approved_identity_in_session(session, node, expected)
        assert stale.revision == expected.revision + 1


def test_session_loader_requires_transaction(approved):
    factory, node, _ = approved
    with factory() as session, pytest.raises(ValueError, match='transaction'):
        ssh_identity.load_approved_identity_in_session(session, node)
