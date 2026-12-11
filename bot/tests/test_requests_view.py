import pytest
from fakes import FakeApi

from wgoctopus_bot.i18n import EN, RU
from wgoctopus_bot.router import (
    Actor,
    Config,
    ResultBundle,
    ShowScreen,
    Toast,
    cmd_admin,
    handle_callback,
)
from wgoctopus_bot.screens import requests_screen


@pytest.mark.asyncio
async def test_requests_tabs_pages_and_render():
    api = FakeApi()
    for i in range(25):
        api.requests[i + 1] = {"id": i + 1, "status": "pending", "type": "access", "username": "alice", "tg_id": 1}
    result = await handle_callback("reqs:pending:2", Actor("root", 2, "admin"), api)
    assert isinstance(result, ShowScreen)
    labels = [b.label for row in result.screen.buttons for b in row]
    assert any("#21" in label for label in labels) and any("#25" in label for label in labels)
    assert [k for k in EN] == [k for k in RU]
    assert "pending" in requests_screen("en", [api.requests[1]], "all", 0, 25, 25).text
    assert (await handle_callback("reqs:all:0", Actor("root", 2, "admin"), api)).screen.buttons[0][0].data == "reqs:all:0"


@pytest.mark.asyncio
@pytest.mark.parametrize("action,status,kind", [("a", "approved", "limit"), ("d", "declined", "access")])
async def test_request_decisions_from_view(action, status, kind):
    api = FakeApi()
    api.requests[1] = {"id": 1, "status": "pending", "type": kind, "username": "alice", "tg_id": 1,
                       "notification_refs": [], "requested_limit": 5, "previous_limit": 2}
    result = await handle_callback(f"req:{action}:1", Actor("root", 2, "admin"), api, Config("", 3))
    assert isinstance(result, ResultBundle) and len(result.results) == 2
    assert api.requests[1]["status"] == status
    again = await handle_callback(f"req:{action}:1", Actor("root", 2, "admin"), api)
    assert isinstance(again, Toast) and again.text


@pytest.mark.asyncio
async def test_requests_non_admin_and_command():
    api = FakeApi()
    denied = await handle_callback("reqs:all:0", Actor("alice", 1, "user"), api)
    assert isinstance(denied, Toast) and denied.alert
    assert isinstance(await cmd_admin("requests", [], Actor("root", 2, "admin"), api, Config("")), ShowScreen)


def test_requests_all_tab_has_table_and_pending_tab_does_not():
    request = {"id": 1, "status": "approved", "type": "limit", "username": "alice", "requested_limit": 5, "requested_at": "2026-01-02T00:00:00", "admin_username": "root"}
    screen = requests_screen("en", [request], "all", 0, 1, 0)
    headers, rows = screen.table
    assert len(headers) == len(rows[0]) == 7
    assert rows[0][0] == "#1" and "@root" in rows[0]
    assert rows[0][-1] == "02.01 00:00"
    assert requests_screen("en", [request], "pending", 0, 1, 0).table is None
    assert requests_screen("en", [], "all", 0, 0, 0).table is None


def test_pending_access_request_uses_tg_id_and_hides_missing_actor():
    request = {"id": 7, "status": "pending", "type": "access", "tg_id": 42, "requested_at": "2026-01-02T00:00:00"}
    screen = requests_screen("en", [request], "pending", 0, 1, 1)
    labels = [b.label for row in screen.buttons for b in row]
    action = next(label for label in labels if label.startswith("#7"))
    assert "id 42" in action and "@—" not in action and "→" not in action
    assert screen.text == "📜 Pending (1)"
    history = requests_screen("en", [request], "all", 0, 1, 1)
    assert "id 42" in history.text and "→" not in history.text and "· —" not in history.text


def test_pagination_has_only_needed_buttons():
    from wgoctopus_bot.screens import _pager

    assert _pager("x", 0, 1) == []
    assert [b.data for b in _pager("x", 0, 3)] == ["noop", "x:1"]
    assert [b.data for b in _pager("x", 2, 3)] == ["x:1", "noop"]
