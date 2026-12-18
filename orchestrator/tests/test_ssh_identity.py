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
