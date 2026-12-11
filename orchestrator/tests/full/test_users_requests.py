import pytest

from wgoctopus_orch import service
from wgoctopus_orch.models import UserRequest
from wgoctopus_orch.service_users import (
    UserError,
    approve_request,
    create_request,
    decline_request,
    ensure_user,
    get_user,
    grant_instance_access,
    list_instance_access,
    list_requests,
)


def test_access_request_approve_once_and_duplicate_pending(session, crypto):
    instance = service.create_instance(session, "wg0", 51820, "192.0.2.10/24", crypto=crypto)
    req = create_request(session, "access", 44, None, "First", None)
    with pytest.raises(UserError) as exc:
        approve_request(session, req.id, 1, "admin")
    assert exc.value.code == "invalid" and req.status == "pending"
    with pytest.raises(UserError): create_request(session, "access", 44, None, None, None)
    approve_request(session, req.id, 1, "admin", instance_ids=[instance.id])
    assert get_user(session, "user44").tg_id == 44
    assert [(access.instance_id, access.device_limit) for access, _ in list_instance_access(session, "user44")] == [(instance.id, None)]
    with pytest.raises(UserError): approve_request(session, req.id, 1, "admin", instance_ids=[instance.id])


def test_limit_request_flow_and_decline(session):
    ensure_user(session, "alice", tg_id=11)
    req = create_request(session, "limit", 11, "alice", "A", None, 5)
    assert req.previous_limit == 3
    assert list_requests(session, status="pending", type="limit") == [req]
    approve_request(session, req.id, 1, "root")
    assert get_user(session, "alice").config_limit == 5
    other = create_request(session, "access", 22, "bob", "B", None)
    decline_request(session, other.id, 1, "root")
    with pytest.raises(UserError): decline_request(session, other.id, 1, "root")


def test_access_approval_grants_exactly_selected_instances_atomically(session, crypto):
    one = service.create_instance(session, "one-net", 51850, "192.0.2.50/24", crypto=crypto)
    two = service.create_instance(session, "two-net", 51851, "192.0.2.51/24", crypto=crypto)
    req = create_request(session, "access", 90, "ninety", None, None)
    with pytest.raises(UserError) as exc:
        approve_request(session, req.id, 1, "root", instance_ids=[one.id, 999])
    assert exc.value.code == "instance_not_found"
    assert req.status == "pending" and get_user(session, "ninety") is None
    approve_request(session, req.id, 1, "root", default_limit=6, instance_ids=[two.id, one.id])
    user = get_user(session, "ninety")
    assert user.config_limit == 6
    access = [(row.instance_id, row.device_limit) for row, _ in list_instance_access(session, "ninety")]
    assert {instance_id for instance_id, _ in access} == {one.id, two.id}
    assert all(device_limit is None for _, device_limit in access)

    ensure_user(session, "taken", tg_id=7)
    conflict = create_request(session, "access", 91, "taken", None, None)
    with pytest.raises(UserError) as exc:
        approve_request(session, conflict.id, 1, "root", instance_ids=[one.id])
    assert exc.value.code == "conflict" and conflict.status == "pending"
    assert get_user(session, "taken").tg_id == 7
    assert [row.instance_id for row, _ in list_instance_access(session, "taken")] == []


def test_access_approval_preserves_existing_grants_and_custom_quotas(session, crypto):
    one = service.create_instance(session, "keep-one", 51852, "192.0.2.52/24", crypto=crypto)
    two = service.create_instance(session, "keep-two", 51853, "192.0.2.53/24", crypto=crypto)
    ensure_user(session, "existing", tg_id=70)
    grant_instance_access(session, "existing", one.id, 5)
    grant_instance_access(session, "existing", two.id, 7)
    req = create_request(session, "access", 70, "existing", None, None)
    approve_request(session, req.id, 1, "root", default_limit=3, instance_ids=[one.id])
    access = {row.instance_id: row.device_limit for row, _ in list_instance_access(session, "existing")}
    assert access == {one.id: 5, two.id: 7}
    assert get_user(session, "existing").config_limit == 3


def test_access_approval_normalizes_legacy_request_username(session, crypto):
    instance = service.create_instance(session, "legacy-net", 51854, "192.0.2.54/24", crypto=crypto)
    legacy = UserRequest(type="access", tg_id=71, username="@Legacy", status="pending")
    invalid = UserRequest(type="access", tg_id=72, username="bad name", status="pending")
    session.add_all([legacy, invalid])
    session.commit()
    approve_request(session, legacy.id, 1, "root", instance_ids=[instance.id])
    approve_request(session, invalid.id, 1, "root", instance_ids=[instance.id])
    assert get_user(session, "legacy").tg_id == 71
    assert get_user(session, "user72").tg_id == 72
    assert [row.instance_id for row, _ in list_instance_access(session, "legacy")] == [instance.id]
    assert [row.instance_id for row, _ in list_instance_access(session, "user72")] == [instance.id]
