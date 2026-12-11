from types import SimpleNamespace

import httpx
import pytest
from fakes import FakeApi

import wgoctopus_bot.router as router_module
from wgoctopus_bot.api import ApiError
from wgoctopus_bot.i18n import t
from wgoctopus_bot.router import (
    Actor,
    AskInput,
    EditAdminCopies,
    Notify,
    ResultBundle,
    ShowScreen,
    Toast,
    cmd_givemepowers,
    handle_callback,
    handle_input,
)
from wgoctopus_bot.screens import Screen

CFG = SimpleNamespace(bot_instance="test", default_config_limit=7)
ADMIN = Actor("root", 2, "admin")
USER = Actor("alice", 1, "user", "ru")
TG_USER = SimpleNamespace(id=44, username="new", first_name="Name", last_name="", lang="ru")


def action(screen, prefix):
    return next(button.data for row in screen.buttons for button in row if button.data.startswith(prefix))


@pytest.mark.asyncio
async def test_access_request_admin_filter_delivery_refs_and_pending():
    api = FakeApi()
    api.admins = [
        {"username": "no-id", "role": "admin", "status": "enabled"},
        {"username": "disabled", "role": "admin", "status": "disabled", "tg_id": 5},
        {"username": "root", "role": "admin", "status": "enabled", "tg_id": 2, "language": "ru"},
        {"username": "second", "role": "admin", "status": "enabled", "tg_id": 6},
    ]
    sent = []

    async def send(tg_id, screen):
        sent.append((tg_id, screen))
        if tg_id == 2:
            raise RuntimeError("Telegram unavailable")
        return (60, 70)

    assert (await cmd_givemepowers(TG_USER, api, send))[0].text == t("ru", "request_sent")
    ident = next(iter(api.requests))
    assert [tg_id for tg_id, _ in sent] == [2, 6]
    assert api.refs[ident] == [[60, 70]]
    assert api.requests[ident]["notification_refs"] == [[60, 70]]

    again = await cmd_givemepowers(TG_USER, api, send)
    assert isinstance(again[0], Toast) and again[0].text == t("ru", "request_pending")


@pytest.mark.asyncio
async def test_access_request_no_admin_and_api_errors():
    api = FakeApi()
    api.admins = []
    assert (await cmd_givemepowers(TG_USER, api, lambda *_: None))[0].text == t("ru", "no_admin")
    api.admins = [{"username": "web-only", "role": "admin", "status": "enabled"}]
    assert (await cmd_givemepowers(TG_USER, api, lambda *_: None))[0].text == t("ru", "request_sent")
    pending = [request for request in api.requests.values() if request.get("tg_id") == TG_USER.id]
    assert len(pending) == 1 and pending[0]["status"] == "pending"
    assert api.refs[pending[0]["id"]] == []
    api.admins = [{"username": "root", "role": "admin", "status": "enabled", "tg_id": 2}]
    api.create_request = _raises(ApiError(422, "bad request"))
    assert (await cmd_givemepowers(TG_USER, api, lambda *_: None))[0].text == t("ru", "api_error")


@pytest.mark.asyncio
async def test_access_approve_default_limit_language_and_forbidden():
    api = FakeApi()
    api.users.pop("alice")
    request = await api.create_request(type="access", tg_id=1, username="fresh", first_name="", last_name="")
    request["language"] = "ru"
    request["notification_refs"] = [[3, 4]]
    api.requests[request["id"]].update(language="ru", notification_refs=[[3, 4]])
    result = await handle_callback(f"req:a:{request['id']}", Actor("stranger", 99, "user"), api, CFG)
    assert isinstance(result, Toast) and result.alert and result.text == t("en", "forbidden")
    assert api.requests[request["id"]]["status"] == "pending"

    picker = await handle_callback(f"req:a:{request['id']}", ADMIN, api, CFG)
    assert isinstance(picker, ShowScreen) and "☐ test" in picker.screen.buttons[0][0].label
    toggled = await handle_callback(f"reqtoggle:{request['id']}:9", ADMIN, api, CFG)
    review_data = action(toggled.screen, f"reqreview:{request['id']}:")
    review = await handle_callback(review_data, ADMIN, api, CFG)
    assert "test" in review.screen.text

    approved = await handle_callback(action(review.screen, f"reqapprove:{request['id']}:"), ADMIN, api, CFG)
    assert isinstance(approved, ResultBundle)
    edit, notify = approved.results
    assert isinstance(edit, EditAdminCopies) and edit.refs == [[3, 4]]
    assert isinstance(notify, Notify) and notify.tg_id == 1
    assert isinstance(notify.screen, Screen)
    assert t("ru", "registered", limit=7) in notify.screen.text
    assert api.users["fresh"]["config_limit"] == 7
    assert api.instance_access["fresh"] == [9]
    duplicate = await handle_callback(f"req:a:{request['id']}", ADMIN, api, CFG)
    assert isinstance(duplicate, Toast) and duplicate.text == t("en", "already_processed")


@pytest.mark.asyncio
async def test_access_approval_uses_persisted_existing_user_language_and_quota():
    api = FakeApi()
    api.users["bob"].update(config_limit=9, language="ru")
    request = await api.create_request(type="access", tg_id=3, username="bob", first_name="", last_name="")
    api.requests[request["id"]].update(language="ru")
    ident = request["id"]
    await handle_callback(f"req:a:{ident}", ADMIN, api, CFG)
    toggled = await handle_callback(f"reqtoggle:{ident}:9", ADMIN, api, CFG)
    review = await handle_callback(action(toggled.screen, f"reqreview:{ident}:"), ADMIN, api, CFG)
    approved = await handle_callback(action(review.screen, f"reqapprove:{ident}:"), ADMIN, api, CFG)
    assert isinstance(approved, ResultBundle)
    notify = approved.results[1]
    assert isinstance(notify, Notify) and isinstance(notify.screen, Screen)
    assert t("ru", "registered", limit=9) in notify.screen.text
    assert api.users["bob"]["config_limit"] == 9


@pytest.mark.asyncio
async def test_access_selection_is_exact_and_rejects_stale_instances():
    api = FakeApi()
    api.instances_data = [{"id": 9, "name": "test"}, {"id": 10, "name": "other"}]
    request = await api.create_request(type="access", tg_id=55, username="multi", first_name="", last_name="")
    ident = request["id"]
    pending = await handle_callback("reqs:pending:0", ADMIN, api, CFG)
    approve_button = next(b.data for row in pending.screen.buttons for b in row if b.data == f"req:a:{ident}")
    assert approve_button == f"req:a:{ident}"

    picker = await handle_callback(approve_button, ADMIN, api, CFG)
    assert [b.data for row in picker.screen.buttons for b in row if b.data.startswith("reqtoggle:")] == [
        f"reqtoggle:{ident}:9", f"reqtoggle:{ident}:10"
    ]
    one = await handle_callback(f"reqtoggle:{ident}:10", ADMIN, api, CFG)
    assert action(one.screen, f"reqreview:{ident}:").startswith(f"reqreview:{ident}:")
    two = await handle_callback(f"reqtoggle:{ident}:9", ADMIN, api, CFG)
    review = await handle_callback(action(two.screen, f"reqreview:{ident}:"), ADMIN, api, CFG)
    approve_data = action(review.screen, f"reqapprove:{ident}:")
    non_admin = await handle_callback(approve_data, Actor("alice", 1, "user"), api, CFG)
    assert isinstance(non_admin, Toast) and non_admin.alert

    api.instances_data = [{"id": 9, "name": "test"}]
    stale = await handle_callback(approve_data, ADMIN, api, CFG)
    assert isinstance(stale, Toast) and stale.text == t("en", "not_found")
    assert api.requests[ident]["status"] == "pending"

    api.instances_data = [{"id": 9, "name": "test"}, {"id": 10, "name": "other"}]
    await handle_callback(f"req:a:{ident}", ADMIN, api, CFG)
    await handle_callback(f"reqtoggle:{ident}:10", ADMIN, api, CFG)
    selected = await handle_callback(f"reqtoggle:{ident}:9", ADMIN, api, CFG)
    current_review = await handle_callback(action(selected.screen, f"reqreview:{ident}:"), ADMIN, api, CFG)
    current_approve = action(current_review.screen, f"reqapprove:{ident}:")
    done = await handle_callback(current_approve, ADMIN, api, CFG)
    assert isinstance(done, ResultBundle)
    assert api.instance_access["multi"] == [10, 9]
    assert api.requests[ident]["status"] == "approved"
    stale_confirm = await handle_callback(current_approve, ADMIN, api, CFG)
    assert isinstance(stale_confirm, Toast) and stale_confirm.text == t("en", "already_processed")


@pytest.mark.asyncio
async def test_selection_confirmation_is_bound_to_reviewed_snapshot():
    api = FakeApi()
    api.instances_data = [{"id": 9, "name": "nine"}, {"id": 10, "name": "ten"}]
    request = await api.create_request(type="access", tg_id=64, username="snapshot", first_name="", last_name="")
    ident = request["id"]

    first_picker = await handle_callback(f"req:a:{ident}", ADMIN, api, CFG)
    assert isinstance(first_picker, ShowScreen)
    first_toggle = await handle_callback(f"reqtoggle:{ident}:9", ADMIN, api, CFG)
    first_review = await handle_callback(action(first_toggle.screen, f"reqreview:{ident}:"), ADMIN, api, CFG)
    old_confirm = action(first_review.screen, f"reqapprove:{ident}:")

    second_picker = await handle_callback(f"req:a:{ident}", ADMIN, api, CFG)
    assert isinstance(second_picker, ShowScreen)
    current_toggle = await handle_callback(f"reqtoggle:{ident}:10", ADMIN, api, CFG)
    current_review = await handle_callback(action(current_toggle.screen, f"reqreview:{ident}:"), ADMIN, api, CFG)
    current_confirm = action(current_review.screen, f"reqapprove:{ident}:")
    assert old_confirm != current_confirm

    stale = await handle_callback(old_confirm, ADMIN, api, CFG)
    assert isinstance(stale, Toast) and stale.text == t("en", "selection_changed")
    assert api.requests[ident]["status"] == "pending" and not api.instance_access.get("snapshot")

    done = await handle_callback(current_confirm, ADMIN, api, CFG)
    assert isinstance(done, ResultBundle)
    assert api.instance_access["snapshot"] == [10]
    assert api.requests[ident]["status"] == "approved"


@pytest.mark.asyncio
async def test_old_confirm_cannot_match_after_draft_loss_and_reopen():
    api = FakeApi()
    api.instances_data = [{"id": 9, "name": "nine"}, {"id": 10, "name": "ten"}]
    request = await api.create_request(type="access", tg_id=65, username="restarted", first_name="", last_name="")
    ident = request["id"]

    await handle_callback(f"req:a:{ident}", ADMIN, api, CFG)
    first_toggle = await handle_callback(f"reqtoggle:{ident}:9", ADMIN, api, CFG)
    first_review = await handle_callback(action(first_toggle.screen, f"reqreview:{ident}:"), ADMIN, api, CFG)
    old_confirm = action(first_review.screen, f"reqapprove:{ident}:")

    # Simulate a process restart: in-memory drafts are gone, then the admin reopens the same request.
    router_module._drafts.clear()
    reopened = await handle_callback(f"req:a:{ident}", ADMIN, api, CFG)
    assert isinstance(reopened, ShowScreen)
    new_toggle = await handle_callback(f"reqtoggle:{ident}:10", ADMIN, api, CFG)
    new_review = await handle_callback(action(new_toggle.screen, f"reqreview:{ident}:"), ADMIN, api, CFG)
    new_confirm = action(new_review.screen, f"reqapprove:{ident}:")
    assert old_confirm != new_confirm

    stale = await handle_callback(old_confirm, ADMIN, api, CFG)
    assert isinstance(stale, Toast) and stale.text == t("en", "selection_changed")
    assert api.requests[ident]["status"] == "pending" and not api.instance_access.get("restarted")

    done = await handle_callback(new_confirm, ADMIN, api, CFG)
    assert isinstance(done, ResultBundle)
    assert api.instance_access["restarted"] == [10]


@pytest.mark.asyncio
async def test_selection_drafts_stay_short_and_scoped_per_request():
    api = FakeApi()
    api.instances_data = [{"id": 10**12 + index, "name": f"instance-{index}"} for index in range(12)]
    first = await api.create_request(type="access", tg_id=61, username="first", first_name="", last_name="")
    second = await api.create_request(type="access", tg_id=62, username="second", first_name="", last_name="")
    one, two = first["id"], second["id"]
    picker = await handle_callback(f"req:a:{one}", ADMIN, api, CFG)
    for instance in api.instances_data[:8]:
        picker = await handle_callback(f"reqtoggle:{one}:{instance['id']}", ADMIN, api, CFG)
    assert all(len(button.data.encode()) <= 64 for row in picker.screen.buttons for button in row)
    first_review_data = action(picker.screen, f"reqreview:{one}:")
    await handle_callback(f"req:a:{two}", ADMIN, api, CFG)
    second_picker = await handle_callback(f"reqtoggle:{two}:{api.instances_data[-1]['id']}", ADMIN, api, CFG)
    second_review_data = action(second_picker.screen, f"reqreview:{two}:")

    first_review = await handle_callback(first_review_data, ADMIN, api, CFG)
    second_review = await handle_callback(second_review_data, ADMIN, api, CFG)
    assert "instance-0" in first_review.screen.text and "instance-11" not in first_review.screen.text
    assert "instance-11" in second_review.screen.text and "instance-0" not in second_review.screen.text

    approved_first = await handle_callback(action(first_review.screen, f"reqapprove:{one}:"), ADMIN, api, CFG)
    approved_second = await handle_callback(action(second_review.screen, f"reqapprove:{two}:"), ADMIN, api, CFG)
    assert isinstance(approved_first, ResultBundle) and isinstance(approved_second, ResultBundle)
    assert api.instance_access["first"] == [instance["id"] for instance in api.instances_data[:8]]
    assert api.instance_access["second"] == [api.instances_data[-1]["id"]]


@pytest.mark.asyncio
async def test_expired_selection_cannot_approve():
    api = FakeApi()
    request = await api.create_request(type="access", tg_id=63, username="expired", first_name="", last_name="")
    ident = request["id"]
    await handle_callback(f"req:a:{ident}", ADMIN, api, CFG)
    toggled = await handle_callback(f"reqtoggle:{ident}:9", ADMIN, api, CFG)
    review = await handle_callback(action(toggled.screen, f"reqreview:{ident}:"), ADMIN, api, CFG)
    confirm = action(review.screen, f"reqapprove:{ident}:")
    malformed = await handle_callback(f"reqapprove:{ident}", ADMIN, api, CFG)
    assert isinstance(malformed, Toast) and malformed.text == t("en", "not_found")
    router_module._drafts.pop((ADMIN.tg_id, ident), None)
    result = await handle_callback(confirm, ADMIN, api, CFG)
    assert isinstance(result, Toast) and result.text == t("en", "selection_expired")
    assert api.requests[ident]["status"] == "pending"


@pytest.mark.asyncio
async def test_givemepowers_registered_disabled_and_no_admin_creation():
    api = FakeApi()
    api.devices_data = [{"id": 1, "owner": "alice", "name": "phone", "instance_id": 9}]
    api.requests[1] = {"id": 1, "status": "approved", "type": "access", "username": "alice", "tg_id": 1}
    registered = await cmd_givemepowers(
        SimpleNamespace(id=1, username="alice", first_name="A", last_name="", lang="en"), api, lambda *_: None
    )
    assert isinstance(registered[0], ShowScreen)
    assert "phone" in registered[0].screen.text and "<b>test:</b> 1/2" in registered[0].screen.text
    assert "Your requests" in registered[0].screen.text

    api.users["alice"]["status"] = "disabled"
    disabled = await cmd_givemepowers(
        SimpleNamespace(id=1, username="alice", first_name="A", last_name="", lang="en"), api, lambda *_: None
    )
    assert disabled[0].text == t("en", "account_disabled")
    api.users["alice"]["status"] = "enabled"

    api.admins = []
    fresh = SimpleNamespace(id=55, username="fresh", first_name="", last_name="", lang="en")
    assert (await cmd_givemepowers(fresh, api, lambda *_: None))[0].text == t("en", "no_admin")
    assert not any(request.get("tg_id") == 55 for request in api.requests.values())


@pytest.mark.asyncio
async def test_request_notification_failure_keeps_single_pending_request():
    api = FakeApi()
    api.users.pop("new", None)

    async def send(*_args):
        raise ConnectionError("telegram down")

    fresh = SimpleNamespace(id=77, username="new", first_name="", last_name="", lang="en")
    assert (await cmd_givemepowers(fresh, api, send))[0].text == t("en", "request_sent")
    pending = [request for request in api.requests.values() if request.get("tg_id") == 77]
    assert len(pending) == 1 and pending[0]["status"] == "pending"
    again = await cmd_givemepowers(fresh, api, send)
    assert again[0].text == t("en", "request_pending")
    assert len([request for request in api.requests.values() if request.get("tg_id") == 77]) == 1



@pytest.mark.asyncio
async def test_decline_request_notifies_requester_and_edits_copies():
    api = FakeApi()
    req = await api.create_request(type="access", tg_id=44, username="new", first_name="", last_name="")
    api.requests[req["id"]].update(language="ru", notification_refs=[[8, 9]])
    result = await handle_callback(f"req:d:{req['id']}", ADMIN, api, CFG)
    assert isinstance(result, ResultBundle)
    assert result.results[0].refs == [[8, 9]]
    assert result.results[1] == Notify(44, t("ru", "declined"))


@pytest.mark.asyncio
async def test_limit_request_validation_duplicate_and_admin_copy():
    api = FakeApi()
    for value in ("nope", "-2", "2"):
        result = await handle_input("limit_req", {}, USER, api, value, CFG)
        assert isinstance(result, Toast) and result.text == t("ru", "limit_invalid")
    assert isinstance(await handle_callback("reqlim", USER, api, CFG), AskInput)
    assert (await handle_input("limit_req", {}, ADMIN, api, "4", CFG)).text == t("en", "admin_use_limit_cmd")

    assert (await handle_input("limit_req", {}, USER, api, "-1", CFG)).text == t("ru", "request_sent")
    req = next(iter(api.requests.values()))
    assert req["requested_limit"] == -1 and req["previous_limit"] == 2
    assert "2" in req["username"] or req["username"] == "alice"
    duplicate = await handle_input("limit_req", {}, USER, api, "5", CFG)
    assert duplicate.text == t("ru", "request_pending")


@pytest.mark.asyncio
async def test_limit_approval_notifies_requester_with_new_limit():
    api = FakeApi()
    req = await api.create_request(type="limit", tg_id=1, username="alice", requested_limit=5)
    api.requests[req["id"]]["notification_refs"] = [[10, 20]]
    result = await handle_callback(f"req:a:{req['id']}", ADMIN, api, CFG)
    assert isinstance(result, ResultBundle)
    assert result.results[0].refs == [[10, 20]]
    assert result.results[1] == Notify(1, t("en", "registered", limit=5))


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ApiError(503, "unavailable"), httpx.ConnectError("offline")])
async def test_request_input_api_errors_become_api_error_toast(error):
    api = FakeApi()
    api.create_request = _raises(error)
    result = await handle_input("limit_req", {}, USER, api, "5", CFG)
    assert isinstance(result, Toast) and result.text == t("ru", "api_error")


def _raises(error):
    async def fail(*args, **kwargs):
        raise error

    return fail


@pytest.mark.asyncio
async def test_admin_lists_beyond_api_page_limits():
    api = FakeApi()
    api.requests = {i: {"id": i, "status": "pending", "type": "access", "username": "u"} for i in range(1, 1201)}
    api.devices_data = [{"id": i, "owner": "alice", "name": f"d{i}", "instance_id": 1} for i in range(1, 451)]
    result = await handle_callback("menu:requests", ADMIN, api, CFG)
    assert not isinstance(result, Toast)
    assert not isinstance(await handle_callback("menu:devices", ADMIN, api, CFG), Toast)
