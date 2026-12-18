import asyncio
from unittest.mock import AsyncMock

import asyncssh
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import node_identity as service
from wgoctopus_orch.models import Base, Event, Node, NodeIdentity


@pytest.fixture
def db(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine, expire_on_commit=False)
    with factory.begin() as session:
        session.add(Node(id=1, name="node", ssh_host="192.0.2.1", ssh_port=22,
                         ssh_user="root", mgmt_mode="ssh", agent_token_enc="x"))
    yield factory
    engine.dispose()


@pytest.fixture
def key():
    return asyncssh.generate_private_key("ssh-ed25519")


def observe(db, key, monkeypatch):
    mock = AsyncMock(return_value=key)
    monkeypatch.setattr(service.asyncssh, "get_server_host_key", mock)
    view = asyncio.run(service.probe(db, 1))
    mock.assert_awaited_once()
    return view


def test_observe_confirm_and_repeat(db, key, monkeypatch):
    with db() as session:
        assert service.identity_status(session.get(Node, 1), None)["state"] == "pending"
    view = observe(db, key, monkeypatch)
    assert view["state"] == "pending"
    with db.begin() as session:
        service.confirm(session, 1, view["revision"], view["candidate"]["fingerprint"], "admin")
    with db() as session:
        assert service.identity_status(session.get(Node, 1), session.get(NodeIdentity, 1))["trusted"]
        assert len(session.scalars(select(Event)).all()) == 1
    with pytest.raises(service.IdentityConflict), db.begin() as session:
        service.confirm(session, 1, view["revision"], view["candidate"]["fingerprint"], "admin")
    with db() as session:
        assert len(session.scalars(select(Event)).all()) == 1


def test_failed_probe_invalidates_candidate(db, key, monkeypatch):
    view = observe(db, key, monkeypatch)
    with db.begin() as session:
        service.confirm(session, 1, view["revision"], view["candidate"]["fingerprint"], "admin")
    view = observe(db, asyncssh.generate_private_key("ssh-ed25519"), monkeypatch)
    assert not view["trusted"]
    monkeypatch.setattr(service.asyncssh, "get_server_host_key", AsyncMock(side_effect=OSError("failed")))
    with pytest.raises(OSError):
        asyncio.run(service.probe(db, 1))
    with db() as session:
        identity = session.get(NodeIdentity, 1)
        assert identity.revision == view["revision"] + 1
        assert identity.observed_key is None
        assert service.fingerprint(identity.trusted_key) == service.fingerprint(key.export_public_key())


@pytest.mark.parametrize("field,value", [("ssh_host", "192.0.2.2"), ("ssh_port", 2222)])
def test_changed_address_rejects_confirmation(db, key, monkeypatch, field, value):
    view = observe(db, key, monkeypatch)
    with db.begin() as session:
        setattr(session.get(Node, 1), field, value)
    with pytest.raises(service.IdentityConflict), db.begin() as session:
        service.confirm(session, 1, view["revision"], view["candidate"]["fingerprint"], "admin")


def test_ipv6_raw_snapshot(db, key, monkeypatch):
    with db.begin() as session:
        session.get(Node, 1).ssh_host = "2001:0db8:0:0:0:0:0:1"
    view = observe(db, key, monkeypatch)
    assert view["candidate"]["host"] == "2001:db8::1"
    with db.begin() as session:
        service.confirm(session, 1, view["revision"], view["candidate"]["fingerprint"], "admin")


@pytest.mark.parametrize("host", ["example.com", "0.0.0.0", "::", "224.0.0.1", "ff02::1"])
def test_invalid_host(host):
    with pytest.raises(ValueError):
        service.canonical_host(host)


def test_probe_concurrent_revision_change(db, key, monkeypatch):
    observe(db, key, monkeypatch)
    async def concurrent(*args, **kwargs):
        with db.begin() as session:
            service.invalidate_identity(session, 1)
        return key
    monkeypatch.setattr(service.asyncssh, "get_server_host_key", AsyncMock(side_effect=concurrent))
    with pytest.raises(service.IdentityConflict):
        asyncio.run(service.probe(db, 1))
    with db() as session:
        assert session.get(NodeIdentity, 1).observed_key is None


def test_confirmation_concurrent_revision_change(db, key, monkeypatch):
    view = observe(db, key, monkeypatch)
    original_cas = service._cas

    def concurrent(session, node_id, raw_host, port, revision, **values):
        with db.begin() as other:
            original_cas(other, node_id, raw_host, port, revision,
                         observed_host=None, observed_port=None, observed_key=None)
        return original_cas(session, node_id, raw_host, port, revision, **values)

    monkeypatch.setattr(service, "_cas", concurrent)
    with pytest.raises(service.IdentityConflict), db.begin() as session:
        service.confirm(session, 1, view["revision"], view["candidate"]["fingerprint"], "admin")
    with db() as session:
        assert session.scalars(select(Event)).all() == []


def test_confirmation_rejects_stale_cached_candidate_with_new_revision(db, key, monkeypatch):
    view = observe(db, key, monkeypatch)
    replacement = asyncssh.generate_private_key('ssh-ed25519')
    with db() as stale:
        cached = stale.get(NodeIdentity, 1)
        with db.begin() as other:
            service.record_observation(other, 1, '192.0.2.1', 22,
                                       replacement.export_public_key(), view['revision'])
        with pytest.raises(service.IdentityConflict):
            service.confirm(stale, 1, view['revision'] + 1,
                            view['candidate']['fingerprint'], 'admin')
        assert cached.revision == view['revision']
    with db() as session:
        identity = session.get(NodeIdentity, 1)
        assert identity.revision == view['revision'] + 1
        assert service.fingerprint(identity.observed_key) == service.fingerprint(replacement.export_public_key())
        assert identity.trusted_key is None
        assert not service.identity_status(session.get(Node, 1), identity)['trusted']
        assert session.scalars(select(Event)).all() == []


def test_new_identity_rolls_back_after_failed_cas(db, key):
    with db.begin() as session:
        session.add(Node(id=2, name='baseline', ssh_host='192.0.2.2', ssh_port=22,
                         ssh_user='root', mgmt_mode='ssh', agent_token_enc='x'))
        session.add(NodeIdentity(node_id=2, revision=3, observed_host='192.0.2.2',
                                 observed_port=22, observed_key=service.public_key(key.export_public_key())))
    with pytest.raises(service.IdentityConflict), db.begin() as session:
        session.get(Node, 1)
        service.record_observation(session, 1, '192.0.2.1', 22, key.export_public_key(), 1)
    with db() as session:
        assert session.get(NodeIdentity, 1) is None
        baseline = session.get(NodeIdentity, 2)
        assert baseline.revision == 3
        assert baseline.observed_host == '192.0.2.2'
        assert baseline.observed_port == 22
        assert baseline.observed_key == service.public_key(key.export_public_key())
        assert session.scalars(select(Event)).all() == []


def test_new_identity_rollback_with_existing_sqlite_transaction(db, key):
    with db() as session:
        session.connection().exec_driver_sql('BEGIN')
        session.get(Node, 1)
        service.record_observation(session, 1, '192.0.2.1', 22, key.export_public_key(), 0)
        session.rollback()
    with db() as session:
        assert session.get(NodeIdentity, 1) is None
        assert session.scalars(select(Event)).all() == []


def test_confirmation_cas_rejects_changed_candidate_at_same_revision(db, key, monkeypatch):
    view = observe(db, key, monkeypatch)
    replacement = service.public_key(asyncssh.generate_private_key('ssh-ed25519').export_public_key())
    original_cas = service._cas

    def concurrent(session, node_id, raw_host, port, revision, **values):
        with db.begin() as other:
            other.get(NodeIdentity, node_id).observed_key = replacement
        return original_cas(session, node_id, raw_host, port, revision, **values)

    monkeypatch.setattr(service, '_cas', concurrent)
    with pytest.raises(service.IdentityConflict), db.begin() as session:
        service.confirm(session, 1, view['revision'], view['candidate']['fingerprint'], 'admin')
    with db() as session:
        identity = session.get(NodeIdentity, 1)
        assert identity.observed_key == replacement
        assert identity.trusted_key is None
        assert session.scalars(select(Event)).all() == []
