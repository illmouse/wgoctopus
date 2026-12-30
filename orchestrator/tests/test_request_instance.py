import pytest
from sqlalchemy import select

from wgoctopus_orch import service_users as users
from wgoctopus_orch.models import BotUser, Instance, UserInstanceAccess, UserRequest


def setup_user(session):
    user = BotUser(username="alice", tg_id=101, config_limit=3)
    a = Instance(name="a", listen_port=10001, address="10.0.0.1/24", private_key_enc="x", public_key="x", obfuscation={})
    b = Instance(name="b", listen_port=10002, address="10.0.1.1/24", private_key_enc="x", public_key="x", obfuscation={})
    session.add_all([user, a, b])
    session.flush()
    session.add_all([UserInstanceAccess(user_id=user.id, instance_id=a.id), UserInstanceAccess(user_id=user.id, instance_id=b.id, device_limit=7)])
    session.commit()
    return user, a, b


def test_approval_changes_only_selected_instance(session):
    user, a, b = setup_user(session)
    request = users.create_request(session, "limit", 101, "alice", None, None, 5, instance_id=a.id)
    assert (request.previous_limit, request.instance_name) == (3, "a")
    users.approve_request(session, request.id, 42, "admin")
    access = session.scalars(select(UserInstanceAccess).order_by(UserInstanceAccess.instance_id)).all()
    assert [item.device_limit for item in access] == [5, 7]
    assert user.config_limit == 3


def test_legacy_pending_cannot_be_approved(session):
    user, a, b = setup_user(session)
    request = UserRequest(type="limit", tg_id=101, requested_limit=5, previous_limit=3)
    session.add(request)
    session.commit()
    with pytest.raises(users.UserError, match="legacy request"):
        users.approve_request(session, request.id, 42, "admin")
    session.refresh(request)
    assert request.status == "pending"
    assert user.config_limit == 3
    users.decline_request(session, request.id, 42, "admin")
    assert request.status == "declined"


def test_revoked_access_cannot_be_approved(session):
    user, a, b = setup_user(session)
    request = users.create_request(session, "limit", 101, "alice", None, None, 5, instance_id=a.id)
    users.revoke_instance_access(session, "alice", a.id)
    with pytest.raises(users.UserError, match="access no longer exists"):
        users.approve_request(session, request.id, 42, "admin")
    session.refresh(request)
    assert request.status == "pending"


def test_deleted_instance_request_cannot_target_reused_id(session):
    user, a, b = setup_user(session)
    request = users.create_request(session, "limit", 101, "alice", None, None, 9, instance_id=b.id)
    ident = b.id
    session.delete(b)
    session.commit()
    replacement = Instance(name="replacement", listen_port=10002, address="10.0.1.1/24", private_key_enc="x", public_key="x", obfuscation={})
    session.add(replacement)
    session.flush()
    assert replacement.id == ident
    session.add(UserInstanceAccess(user_id=user.id, instance_id=ident, device_limit=2))
    session.commit()
    session.refresh(request)
    assert request.instance_id is None
    with pytest.raises(users.UserError, match="legacy request"):
        users.approve_request(session, request.id, 42, "admin")
    assert session.scalar(select(UserInstanceAccess.device_limit).where(UserInstanceAccess.instance_id == ident)) == 2


def test_stale_approval_rolls_back_decision_and_outbox(session):
    from wgoctopus_orch.models import TelegramNotification

    user, a, _ = setup_user(session)
    request = users.create_request(session, "limit", 101, "alice", None, None, 5, instance_id=a.id)
    access = session.scalar(select(UserInstanceAccess).where(UserInstanceAccess.instance_id == a.id))
    access.device_limit = 7
    session.commit()
    with pytest.raises(users.UserError, match="no longer increases"):
        users.approve_request(session, request.id, 42, "admin")
    session.refresh(request)
    assert request.status == "pending"
    assert access.device_limit == 7
    assert session.scalar(select(TelegramNotification).where(TelegramNotification.request_id == request.id)) is None


def test_database_rejects_duplicate_pending_limit(session):
    from sqlalchemy.exc import IntegrityError

    _, a, _ = setup_user(session)
    users.create_request(session, "limit", 101, "alice", None, None, 5, instance_id=a.id)
    with pytest.raises(IntegrityError), session.begin_nested():
        session.add(UserRequest(type="limit", tg_id=101, instance_id=a.id, requested_limit=6))
        session.flush()


def test_migration_round_trip_preserves_legacy_requests(tmp_path):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "migrations"))
    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config.set_main_option("sqlalchemy.url", url)
    config.attributes["wgoctopus_explicit_url"] = True
    command.upgrade(config, "0038_handoff_management_user")
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO user_requests (type, status, tg_id, requested_at, notification_refs) VALUES ('limit', 'pending', 101, CURRENT_TIMESTAMP, '[]')"))
    command.upgrade(config, "head")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT instance_id FROM user_requests")).scalar() is None
        assert any(row[2] == "instances" and row[6] == "SET NULL" for row in conn.exec_driver_sql("PRAGMA foreign_key_list(user_requests)"))
        assert any(row[1] == "uq_pending_limit_request" and row[2] for row in conn.exec_driver_sql("PRAGMA index_list(user_requests)"))
    command.downgrade(config, "0038_handoff_management_user")
    command.upgrade(config, "head")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM user_requests")).scalar() == 1
    engine.dispose()


def test_outbox_failure_rolls_back_approval(session, monkeypatch):
    from wgoctopus_orch import bot_notifications
    from wgoctopus_orch.models import TelegramNotification

    _, a, _ = setup_user(session)
    request = users.create_request(session, "limit", 101, "alice", None, None, 5, instance_id=a.id)
    request_id, instance_id = request.id, a.id
    session.commit()

    def fail(*args, **kwargs):
        raise RuntimeError("outbox unavailable")

    monkeypatch.setattr(bot_notifications, "enqueue_decision", fail)
    with pytest.raises(RuntimeError, match="outbox unavailable"):
        users.approve_request(session, request_id, 42, "admin")
    session.expire_all()
    assert session.get(UserRequest, request_id).status == "pending"
    assert session.scalar(select(UserInstanceAccess.device_limit).where(UserInstanceAccess.instance_id == instance_id)) is None
    assert session.scalar(select(TelegramNotification).where(TelegramNotification.request_id == request_id)) is None


@pytest.mark.parametrize("outer_transaction", [False, True])
def test_create_request_event_failure_rolls_back_sqlite(session, monkeypatch, outer_transaction):
    from sqlalchemy.orm import Session

    if outer_transaction:
        session.execute(select(UserRequest.id)).all()

    def fail(*args, **kwargs):
        assert session.scalar(select(UserRequest.id).where(UserRequest.tg_id == 999)) is not None
        raise RuntimeError("event failed")

    monkeypatch.setattr(users.service, "_event", fail)
    with pytest.raises(RuntimeError, match="event failed"):
        users.create_request(session, "access", 999, None, None, None)
    session.rollback()
    with Session(session.get_bind()) as check:
        assert check.scalar(select(UserRequest.id).where(UserRequest.tg_id == 999)) is None


def test_create_request_outer_rollback_removes_request_and_event(session):
    from sqlalchemy.orm import Session
    from wgoctopus_orch.models import Event

    session.execute(select(UserRequest.id)).all()
    row = users.create_request(session, "access", 999, None, None, None)
    request_id = row.id
    session.rollback()
    with Session(session.get_bind()) as check:
        assert check.get(UserRequest, request_id) is None
        assert check.scalar(select(Event.id).where(Event.kind == "request.created", Event.subject == str(request_id))) is None


def test_create_request_duplicate_conflict(session):
    _, a, _ = setup_user(session)
    users.create_request(session, "limit", 101, "alice", None, None, 5, instance_id=a.id)
    with pytest.raises(users.UserError, match="pending request exists") as error:
        users.create_request(session, "limit", 101, "alice", None, None, 6, instance_id=a.id)
    assert error.value.code == "conflict"


def test_create_request_database_conflict_after_precheck(session, monkeypatch):
    _, a, _ = setup_user(session)
    instance_id = a.id
    users.create_request(session, "limit", 101, "alice", None, None, 5, instance_id=instance_id)
    session.commit()
    original = session.scalar
    skipped = False

    def scalar(statement, *args, **kwargs):
        nonlocal skipped
        if not skipped and "FROM user_requests" in str(statement):
            skipped = True
            return None
        return original(statement, *args, **kwargs)

    monkeypatch.setattr(session, "scalar", scalar)
    with pytest.raises(users.UserError, match="pending request exists") as error:
        users.create_request(session, "limit", 101, "alice", None, None, 6, instance_id=instance_id)
    assert skipped and error.value.code == "conflict"
    assert len(session.scalars(select(UserRequest).where(UserRequest.tg_id == 101)).all()) == 1


def test_create_request_unrelated_integrity_error_propagates(session, monkeypatch):
    from sqlalchemy.exc import IntegrityError

    def fail(*args, **kwargs):
        raise IntegrityError("INSERT", {}, ValueError("other constraint"))

    monkeypatch.setattr(session, "flush", fail)
    with pytest.raises(IntegrityError, match="other constraint"):
        users.create_request(session, "access", 999, None, None, None)
