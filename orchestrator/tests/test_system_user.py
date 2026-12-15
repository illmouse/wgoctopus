import pytest
from sqlalchemy import delete, select

from wgoctopus_orch import service, service_users
from wgoctopus_orch.models import User


def test_system_user_repair_is_idempotent_and_secure(session):
    session.execute(delete(User).where(User.username == 'system'))
    user = service_users.ensure_system_user(session)
    assert service_users.ensure_system_user(session).id == user.id
    assert (user.role, user.status, user.config_limit, user.web_enabled, user.source) == (
        'viewer', 'disabled', 0, False, 'local'
    )
    assert (user.password_hash, user.tg_id, user.tg_username, user.subject) == (None, None, None, None)
    assert len(session.scalars(select(User).where(User.username == 'system')).all()) == 1


@pytest.mark.parametrize('field,value', [
    ('role', 'admin'), ('status', 'enabled'), ('web_enabled', True),
    ('password_hash', 'hash'), ('tg_id', 123), ('tg_username', 'someone'),
    ('source', 'oidc'), ('subject', 'subject'),
])
def test_system_identity_conflict_is_not_modified(session, field, value):
    user = session.scalar(select(User).where(User.username == 'system'))
    setattr(user, field, value)
    session.flush()
    with pytest.raises(service_users.UserError, match='conflicting identity'):
        service_users.ensure_system_user(session)
    assert getattr(user, field) == value


def test_probe_creation_repairs_missing_system(session, crypto):
    session.execute(delete(User).where(User.username == 'system'))
    instance = service.create_instance(session, 'wg0', 51820, '10.0.0.1/24', crypto=crypto)
    peer = service.add_peer(session, instance.id, 'probe', owner=service.PROBE_OWNER, crypto=crypto)
    user = session.get(User, peer.user_id)
    assert user.username == 'system'
    assert user.status == 'disabled'
    assert peer.owner == service.PROBE_OWNER


def test_probe_import_repairs_missing_system(session, crypto):
    session.execute(delete(User).where(User.username == "system"))
    instance = service.create_instance(session, "wg0", 51820, "10.0.0.1/24", crypto=crypto)
    peer = service.import_peer(session, instance.id, "probe", public_key="probe-key",
                               allowed_ip="10.0.0.2", owner=service.PROBE_OWNER, crypto=crypto)
    user = session.get(User, peer.user_id)
    assert (user.username, user.status, peer.owner) == ("system", "disabled", service.PROBE_OWNER)


def test_startup_repair_persists_and_is_idempotent(tmp_path, crypto, monkeypatch):
    from fastapi.testclient import TestClient
    from test_smoke import build

    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as session:
        session.execute(delete(User).where(User.username == "system"))
    ids = []
    for _ in range(2):
        with TestClient(app), sessions() as session:
            users = session.scalars(select(User).where(User.username == "system")).all()
            assert len(users) == 1
            user = users[0]
            ids.append(user.id)
            assert (user.role, user.status, user.config_limit, user.web_enabled, user.source) == (
                "viewer", "disabled", 0, False, "local"
            )
    assert ids[0] == ids[1]
    with sessions() as session:
        assert session.get(User, ids[0]).username == "system"
    engine.dispose()


def test_startup_conflict_preserves_identity(tmp_path, crypto, monkeypatch):
    from fastapi.testclient import TestClient
    from test_smoke import build

    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as session:
        user = session.scalar(select(User).where(User.username == "system"))
        user.role = "admin"
        user.password_hash = "real-identity"
        user_id = user.id
    with pytest.raises(service_users.UserError, match="conflicting identity"), TestClient(app):
        pass
    with sessions() as session:
        user = session.get(User, user_id)
        assert (user.role, user.password_hash) == ("admin", "real-identity")
    engine.dispose()
