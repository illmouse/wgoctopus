import re

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from . import bot_notifications, service
from .models import (
    AdminUsernameHistory,
    BotUser,
    Instance,
    Peer,
    UserInstanceAccess,
    UserRequest,
    now_utc,
)


class UserError(Exception):
    def __init__(self, code, message):
        self.code = code
        super().__init__(message)


def normalize_username(value):
    value = str(value).strip().lstrip("@").lower()
    if not re.fullmatch(r"[a-z0-9_]{1,64}", value):
        raise UserError("invalid", "invalid username")
    return value


def _history(session, username):
    session.merge(AdminUsernameHistory(username=username))


def ensure_system_user(session):
    with service._transaction(session):
        user = session.scalar(select(BotUser).where(BotUser.username == "system"))
        if user is None:
            user = BotUser(username="system", role="viewer", status="disabled",
                           config_limit=0, web_enabled=False, source="local")
            session.add(user)
            session.flush()
        elif (user.role != "viewer" or user.status != "disabled" or user.config_limit != 0
              or user.web_enabled or user.source != "local" or user.password_hash is not None
              or user.tg_id is not None or user.tg_username is not None or user.subject is not None):
            raise UserError("conflict", "reserved system username belongs to a conflicting identity")
        return user


def ensure_user(session, username, *, role="user", config_limit=3, tg_id=None):
    username = normalize_username(username)
    if role not in {"admin", "user"} or config_limit < -1:
        raise UserError("invalid", "invalid role or limit")
    with service._transaction(session):
        user = session.scalar(select(BotUser).where(BotUser.username == username))
        if user:
            if role == "admin" and user.role != "admin" and session.get(AdminUsernameHistory, username):
                raise UserError("forbidden", "admin username is reserved")
            return user
        if role == "admin" and session.get(AdminUsernameHistory, username):
            raise UserError("forbidden", "admin username is reserved")
        user = BotUser(username=username, tg_username=username if tg_id is not None else None,
                       role=role, config_limit=config_limit, tg_id=tg_id)
        session.add(user)
        if role == "admin":
            _history(session, username)
        session.flush()
        service._event(session, "user.created", user.username)
        return user


def ensure_admin(session, username):
    user = ensure_user(session, username, role="admin", config_limit=-1)
    with service._transaction(session):
        _history(session, user.username)
    return user


def get_user(session, username):
    return session.scalar(select(BotUser).where(BotUser.username == normalize_username(username)))


def list_users(session, status=None, role=None):
    q = select(BotUser).where(BotUser.username != "system")
    if status: q = q.where(BotUser.status == status)
    if role: q = q.where(BotUser.role == role)
    return session.scalars(q.order_by(BotUser.username)).all()


def resolve_user(session, tg_id, username, *, language=None):
    username = normalize_username(username) if username else None
    with service._transaction(session):
        user = session.scalar(select(BotUser).where(BotUser.tg_id == tg_id))
        if user:
            if username:
                conflict = session.scalar(select(BotUser.id).where(
                    BotUser.id != user.id,
                    (BotUser.username == username) | (BotUser.tg_username == username),
                ))
                if conflict:
                    raise UserError("conflict", "username already exists")
                user.tg_username = username
            if language is not None: user.language = language
            return user
        user = session.scalar(select(BotUser).where(BotUser.username == username)) if username else None
        if user is None and username:
            user = session.scalar(select(BotUser).where(BotUser.tg_username == username))
        if user:
            if user.tg_id is not None and user.tg_id != tg_id: return None
            user.tg_id = tg_id
            user.tg_username = username
            if language is not None: user.language = language
        return user


def link_telegram_username(session, user, username):
    username = normalize_username(username) if username else None
    if username and session.scalar(select(BotUser.id).where(
        BotUser.id != user.id,
        (BotUser.username == username) | (BotUser.tg_username == username),
    )):
        raise UserError("conflict", "username already exists")
    user.tg_username = username
    return user


def set_limit(session, username, limit):
    if limit < -1: raise UserError("invalid", "invalid limit")
    with service._transaction(session):
        user = get_user(session, username)
        if not user: raise UserError("not_found", "user not found")
        user.config_limit = limit
        return user


def set_role(session, username, role):
    if role not in {"admin", "operator", "viewer", "user"}: raise UserError("invalid", "invalid role")
    with service._transaction(session):
        user = get_user(session, username)
        if not user: raise UserError("not_found", "user not found")
        if role == "admin" and user.tg_id is None and not user.web_enabled:
            raise UserError("not_allowed", "admin requires Telegram id")
        if user.role == "admin" and role != "admin" and session.scalar(
            select(func.count()).select_from(BotUser).where(
                BotUser.role == "admin", BotUser.id != user.id
            )
        ) == 0:
            raise UserError("forbidden", "cannot demote last admin")
        user.role = role
        if role == "admin": _history(session, user.username)
        return user


def _peer_rows(session, username):
    user = get_user(session, username)
    return session.scalars(select(Peer).where(Peer.user_id == user.id)).all() if user else []


def disable_user(session, username, by, *, crypto=None):
    user = get_user(session, username)
    if not user: raise UserError("not_found", "user not found")
    if user.role == "admin": raise UserError("forbidden", "cannot disable admin")
    with service._transaction(session):
        user.status = "disabled"
        service._event(session, "user.disabled", user.username)
    for peer in _peer_rows(session, user.username): service.set_peer_enabled(session, peer.id, False, crypto)
    return user


def enable_user(session, username, *, crypto=None):
    user = get_user(session, username)
    if not user: raise UserError("not_found", "user not found")
    if user.role == "admin": raise UserError("forbidden", "cannot enable admin")
    with service._transaction(session):
        user.status = "enabled"
        service._event(session, "user.enabled", user.username)
    for peer in _peer_rows(session, user.username): service.set_peer_enabled(session, peer.id, True, crypto)
    return user


def delete_user(session, username, *, crypto=None):
    user = get_user(session, username)
    if not user: raise UserError("not_found", "user not found")
    if user.role == "admin" and session.scalar(select(func.count()).select_from(BotUser).where(BotUser.role == "admin")) < 2:
        raise UserError("forbidden", "cannot delete last admin")
    for peer in _peer_rows(session, user.username): service.remove_peer(session, peer.id, crypto)
    with service._transaction(session):
        service._event(session, "user.deleted", user.username)
        session.delete(user)
    return True


def count_user_devices(session, username):
    user = get_user(session, username)
    return session.scalar(select(func.count()).select_from(Peer).where(Peer.user_id == user.id)) if user else 0


def list_instance_access(session, username):
    user = get_user(session, username)
    if not user:
        raise UserError("not_found", "user not found")
    return session.execute(
        select(UserInstanceAccess, Instance)
        .join(Instance, Instance.id == UserInstanceAccess.instance_id)
        .where(UserInstanceAccess.user_id == user.id)
        .order_by(Instance.name)
    ).all()


def list_instance_access_users(session, instance_id):
    return session.execute(
        select(UserInstanceAccess, BotUser)
        .join(BotUser, BotUser.id == UserInstanceAccess.user_id)
        .where(UserInstanceAccess.instance_id == instance_id, BotUser.username != "system")
        .order_by(BotUser.username)
    ).all()


def accessible_instances(session, username):
    user = get_user(session, username)
    if not user:
        raise UserError("not_found", "user not found")
    if user.role == "admin":
        return [(instance, None) for instance in session.scalars(select(Instance).order_by(Instance.name))]
    return session.execute(
        select(Instance, UserInstanceAccess)
        .join(UserInstanceAccess, UserInstanceAccess.instance_id == Instance.id)
        .where(UserInstanceAccess.user_id == user.id)
        .order_by(Instance.name)
    ).all()


def grant_instance_access(session, username, instance_id, device_limit=None):
    if device_limit is not None and device_limit < -1:
        raise UserError("invalid", "device limit must be -1 or greater")
    user = get_user(session, username)
    if not user:
        raise UserError("not_found", "user not found")
    if user.username == "system":
        raise UserError("forbidden", "system user cannot receive instance access")
    if not session.get(Instance, instance_id):
        raise UserError("instance_not_found", "instance not found")
    with service._transaction(session):
        access = session.scalar(select(UserInstanceAccess).where(
            UserInstanceAccess.user_id == user.id,
            UserInstanceAccess.instance_id == instance_id,
        ))
        created = access is None
        if access is None:
            access = UserInstanceAccess(user_id=user.id, instance_id=instance_id, device_limit=device_limit)
            session.add(access)
        else:
            access.device_limit = device_limit
        service._event(session, "user.instance_access_granted" if created else "user.instance_access_updated",
                       user.username, {"instance_id": instance_id, "device_limit": device_limit})
        session.flush()
        return access


def ensure_instance_access(session, username, instance_id):
    """Ensure a grant exists without changing an existing per-instance quota."""
    user = get_user(session, username)
    if not user:
        raise UserError("not_found", "user not found")
    existing = session.scalar(select(UserInstanceAccess).where(
        UserInstanceAccess.user_id == user.id,
        UserInstanceAccess.instance_id == instance_id,
    ))
    if existing is not None:
        return existing
    return grant_instance_access(session, username, instance_id, None)


def revoke_instance_access(session, username, instance_id):
    user = get_user(session, username)
    if not user:
        raise UserError("not_found", "user not found")
    access = session.scalar(select(UserInstanceAccess).where(
        UserInstanceAccess.user_id == user.id,
        UserInstanceAccess.instance_id == instance_id,
    ))
    if access is None:
        raise UserError("not_found", "instance access not found")
    with service._transaction(session):
        session.delete(access)
        service._event(session, "user.instance_access_revoked", user.username, {"instance_id": instance_id})
    return True


def check_instance_access(session, user, instance_id, *, check_limit=True):
    if user.role == "admin":
        return -1
    access = session.scalar(select(UserInstanceAccess).where(
        UserInstanceAccess.user_id == user.id,
        UserInstanceAccess.instance_id == instance_id,
    ))
    if access is None:
        raise UserError("instance_access_required", "user does not have access to this instance")
    limit = access.device_limit if access.device_limit is not None else user.config_limit
    if check_limit and limit != -1:
        used = session.scalar(select(func.count()).select_from(Peer).where(
            Peer.user_id == user.id, Peer.instance_id == instance_id,
        ))
        if used >= limit:
            raise UserError("device_limit_reached", "device limit reached for this instance")
    return limit


def create_request(session, kind, tg_id, username, first_name, last_name, requested_limit=None, notification_refs=None, instance_id=None):
    username = normalize_username(username) if username else None
    if kind not in {"access", "limit"}: raise UserError("invalid", "invalid request type")
    # A SQLite SAVEPOINT must not be the outermost transaction.
    if session.in_transaction() and session.get_bind().dialect.name == "sqlite":
        connection = session.connection()
        if not connection.connection.driver_connection.in_transaction:
            connection.exec_driver_sql("BEGIN")
    try:
        with service._transaction(session):
            if kind == "access":
                if session.scalar(select(UserRequest.id).where(UserRequest.type == kind, UserRequest.tg_id == tg_id, UserRequest.status == "pending")): raise UserError("conflict", "pending request exists")
                previous = None
            else:
                user = session.scalar(select(BotUser).where(BotUser.tg_id == tg_id))
                if not user: raise UserError("not_found", "user not found")
                if instance_id is None: raise UserError("invalid", "instance is required")
                instance = session.get(Instance, instance_id)
                if not instance: raise UserError("instance_not_found", "instance not found")
                previous = check_instance_access(session, user, instance_id, check_limit=False)
                if user.role == "admin": raise UserError("forbidden", "administrators have unlimited access")
                if requested_limit is None or requested_limit < -1 or previous == -1 or (requested_limit != -1 and requested_limit <= previous): raise UserError("invalid", "requested limit must increase current limit")
                if session.scalar(select(UserRequest.id).where(UserRequest.type == kind, UserRequest.tg_id == tg_id, UserRequest.instance_id == instance_id, UserRequest.status == "pending")): raise UserError("conflict", "pending request exists")
            row = UserRequest(type=kind, tg_id=tg_id, username=username, first_name=first_name, last_name=last_name, requested_limit=requested_limit, previous_limit=previous, instance_id=instance_id if kind == "limit" else None, instance_name=instance.name if kind == "limit" else None, notification_refs=notification_refs or [])
            session.add(row)
            session.flush()
            service._event(session, "request.created", str(row.id))
            return row

    except IntegrityError as exc:
        if (kind == "limit" and str(exc.orig) == "UNIQUE constraint failed: user_requests.tg_id, user_requests.instance_id" and session.scalar(select(UserRequest.id).where(
            UserRequest.type == kind, UserRequest.tg_id == tg_id,
            UserRequest.instance_id == instance_id, UserRequest.status == "pending"
        ))):
            raise UserError("conflict", "pending request exists") from None
        raise


def list_requests(session, status=None, type=None, username=None, limit=100, offset=0):
    q = select(UserRequest)
    if status: q = q.where(UserRequest.status == status)
    if type: q = q.where(UserRequest.type == type)
    if username: q = q.where(UserRequest.username == normalize_username(username))
    return session.scalars(q.order_by(UserRequest.id.desc()).limit(limit).offset(offset)).all()


def set_request_refs(session, id, refs):
    with service._transaction(session):
        row = session.get(UserRequest, id)
        if not row: raise UserError("not_found", "request not found")
        row.notification_refs = refs
        return row


def _selected_instance_ids(session, instance_ids):
    """Validate an explicit instance selection for an access approval."""
    if not instance_ids:
        raise UserError("invalid", "select at least one instance")
    try:
        ids = [int(value) for value in instance_ids]
    except (TypeError, ValueError):
        raise UserError("invalid", "invalid instance selection") from None
    if any(value < 1 for value in ids):
        raise UserError("invalid", "invalid instance selection")
    ids = list(dict.fromkeys(ids))
    found = set(session.scalars(select(Instance.id).where(Instance.id.in_(ids))).all())
    if len(found) != len(ids):
        raise UserError("instance_not_found", "instance not found")
    return ids


def _request_username(row):
    """Resolve a legacy or current request username once, before lookups and grants."""
    if row.username:
        try:
            return normalize_username(row.username)
        except UserError:
            pass
    return f"user{row.tg_id}"


def _decide(session, id, status, admin_tg_id, admin_username, default_limit=3, instance_ids=None,
            notify_telegram=True):
    if default_limit < -1:
        raise UserError("invalid", "invalid default limit")
    with service._transaction(session):
        row = session.get(UserRequest, id)
        if not row: raise UserError("not_found", "request not found")
        if row.status != "pending": raise UserError("conflict", "request already processed")
        selected = _selected_instance_ids(session, instance_ids) if status == "approved" and row.type == "access" else []
        # Claim the pending row first so a concurrent decision cannot create a second user or grant set.
        claimed = session.execute(
            update(UserRequest)
            .where(UserRequest.id == id, UserRequest.status == "pending")
            .values(
                status=status,
                admin_id=admin_tg_id,
                admin_username=normalize_username(admin_username) if admin_username else None,
                decided_at=now_utc(),
            )
        )
        if claimed.rowcount != 1:
            raise UserError("conflict", "request already processed")
        if status == "approved":
            if row.type == "access":
                username = _request_username(row)
                existing = session.scalar(select(BotUser).where(BotUser.username == username))
                if existing and existing.tg_id not in (None, row.tg_id): raise UserError("conflict", "username belongs to another user")
                created = not existing
                if not existing: existing = BotUser(username=username, tg_id=row.tg_id, config_limit=default_limit)
                else: existing.tg_id = row.tg_id
                session.add(existing)
                session.flush()
                if created: service._event(session, "user.created", existing.username)
                for instance_id in selected:
                    # Grant only missing access; an existing per-instance quota stays untouched.
                    ensure_instance_access(session, existing.username, instance_id)
                if notify_telegram:
                    bot_notifications.enqueue_access_approved(
                        session, row, limit=existing.config_limit, language=existing.language,
                    )
            else:
                user = session.scalar(select(BotUser).where(BotUser.tg_id == row.tg_id))
                if not user: raise UserError("not_found", "user not found")
                if row.instance_id is None:
                    raise UserError("invalid", "legacy request has no instance; decline and submit a new request")
                access = session.scalar(select(UserInstanceAccess).where(
                    UserInstanceAccess.user_id == user.id, UserInstanceAccess.instance_id == row.instance_id
                ).with_for_update())
                if access is None or session.get(Instance, row.instance_id) is None:
                    raise UserError("instance_access_required", "instance access no longer exists")
                current = access.device_limit if access.device_limit is not None else user.config_limit
                if current == -1 or (row.requested_limit != -1 and row.requested_limit <= current):
                    raise UserError("conflict", "requested limit no longer increases current limit")
                access.device_limit = row.requested_limit
                if notify_telegram:
                    bot_notifications.enqueue_decision(
                        session, row, kind="limit_approved", limit=access.device_limit, language=user.language,
                    )
        elif row.type == "limit" and notify_telegram:
            user = session.scalar(select(BotUser).where(BotUser.tg_id == row.tg_id))
            bot_notifications.enqueue_decision(
                session, row, kind="limit_declined", language=user.language if user else None,
            )
        service._event(session, "request." + status, str(row.id))
        session.refresh(row)
        return row


def approve_request(session, id, admin_tg_id, admin_username, default_limit=3, instance_ids=None,
                    notify_telegram=True):
    return _decide(session, id, "approved", admin_tg_id, admin_username, default_limit, instance_ids,
                   notify_telegram)


def decline_request(session, id, admin_tg_id, admin_username, notify_telegram=True):
    return _decide(session, id, "declined", admin_tg_id, admin_username, notify_telegram=notify_telegram)


def create_device(session, username, name, instance_id, *, crypto=None, admin_bypass=False):
    user = get_user(session, username)
    if not user: raise UserError("not_found", "user not found")
    if user.status != "enabled": raise UserError("forbidden", "user disabled")
    if name is not None and not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", name): raise UserError("invalid", "invalid device name")
    check_instance_access(session, user, instance_id, check_limit=not admin_bypass)
    return service.add_peer(
        session, instance_id, name, owner=user.username, crypto=crypto,
        bypass_device_limit=admin_bypass,
    )


def rename_device(session, peer_id, new_name):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", new_name or ""): raise UserError("invalid", "invalid device name")
    with service._transaction(session):
        peer = session.get(Peer, peer_id)
        if not peer: raise UserError("not_found", "peer not found")
        if session.scalar(select(Peer.id).where(Peer.instance_id == peer.instance_id, Peer.id != peer_id, func.lower(Peer.name) == new_name.lower())): raise UserError("conflict", "device name exists")
        peer.name = new_name
        return peer
