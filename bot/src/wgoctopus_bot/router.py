"""Pure command and callback routing."""

import re
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx

from .api import ApiError
from .i18n import lang_from_code, t
from .screens import (
    Button,
    Screen,
    device_card,
    device_delete_confirm,
    devices_screen,
    instance_picker_screen,
    main_menu,
    powers_screen,
    registration_done_screen,
    request_admin_screen,
    request_confirm_screen,
    request_done_text,
    request_instances_screen,
    requests_screen,
    user_card,
    user_delete_confirm,
    users_screen,
)

NAME = re.compile(r"^[A-Za-z0-9_-]{1,15}$")


@dataclass(frozen=True)
class Actor:
    """Authenticated Telegram identity."""

    username: str
    tg_id: int
    role: str
    lang: str = "en"


@dataclass(frozen=True)
class ShowScreen:
    screen: Screen
    edit: bool = False


@dataclass(frozen=True)
class SendDocument:
    filename: str
    content: bytes
    caption: str


@dataclass(frozen=True)
class Notify:
    tg_id: int
    screen: Screen | str


@dataclass(frozen=True)
class EditAdminCopies:
    refs: list[list[int]]
    text: str


@dataclass(frozen=True)
class AskInput:
    kind: str
    payload: dict[str, Any]
    prompt: str


@dataclass(frozen=True)
class Toast:
    text: str
    alert: bool = False


@dataclass(frozen=True)
class ResultBundle:
    """Multiple effects produced by one decision."""

    results: list["Result"]
    request_id: int | None = None


Result = ShowScreen | SendDocument | Notify | EditAdminCopies | AskInput | Toast | ResultBundle
SendCallback = Callable[[int, Screen], Awaitable[tuple[int, int] | None]]


@dataclass(frozen=True)
class Config:
    """Router settings required by orchestrator operations."""

    bot_instance: str
    default_config_limit: int = 3


def _default_limit(config: Any) -> int:
    """Read the inherited user quota from either router or bot settings."""
    return int(getattr(config, "default_config_limit", getattr(config, "default_limit", 3)))


# Admin/request-scoped registration drafts keep callback_data short and prevent crossover.
@dataclass(frozen=True)
class Draft:
    """A reviewed instance selection bound to one admin and request."""

    revision: str
    selected: list[int]


_DRAFT_TTL = 900.0
_MAX_DRAFTS = 512
_drafts: dict[tuple[int, int], tuple[float, str, list[int]]] = {}


def _new_revision() -> str:
    return secrets.token_urlsafe(9)


def _draft_key(actor: Actor, request_id: int) -> tuple[int, int]:
    return actor.tg_id, request_id


def _prune_drafts(now: float) -> None:
    for key, (expires, _, _) in list(_drafts.items()):
        if expires <= now:
            _drafts.pop(key, None)
    while len(_drafts) > _MAX_DRAFTS:
        _drafts.pop(next(iter(_drafts)))


def _get_draft(actor: Actor, request_id: int) -> Draft | None:
    now = time.monotonic()
    _prune_drafts(now)
    entry = _drafts.get(_draft_key(actor, request_id))
    return Draft(entry[1], list(entry[2])) if entry else None


def _set_draft(actor: Actor, request_id: int, selected: list[int]) -> Draft:
    now = time.monotonic()
    _prune_drafts(now)
    selected = list(dict.fromkeys(selected))
    revision = _new_revision()
    _drafts[_draft_key(actor, request_id)] = (now + _DRAFT_TTL, revision, selected)
    while len(_drafts) > _MAX_DRAFTS:
        _drafts.pop(next(iter(_drafts)))
    return Draft(revision, list(selected))


def _drop_draft(actor: Actor, request_id: int) -> None:
    _drafts.pop(_draft_key(actor, request_id), None)


def _authorize(actor: Actor, device: dict[str, Any]) -> None:
    if actor.role != "admin" and device.get("owner") != actor.username:
        raise PermissionError


def _api_error(exc: ApiError, actor: Actor, used: Any = "—", limit: Any = "—") -> Toast:
    if exc.status == 403:
        message = t(actor.lang, "device_limit_reached", used=used, limit=limit)
    elif exc.status == 404:
        message = t(actor.lang, "not_found")
    elif exc.status == 409:
        message = t(actor.lang, "name_taken")
    else:
        message = t(actor.lang, "api_error")
    return Toast(message)


_FAILOVER_ERRORS = {"not_found": "fo_not_found", "not_pending": "fo_not_pending", "expired": "fo_expired",
                    "stale": "fo_stale", "no_candidate": "fo_no_candidate"}


async def _failover(data: str, actor: Actor, api: Any) -> Result:
    if actor.role != "admin":
        return Toast(t(actor.lang, "forbidden"), alert=True)
    parts = data.split(":")
    if len(parts) != 3 or parts[1] not in ("c", "r") or not parts[2].isdigit():
        return Toast(t(actor.lang, "not_found"))
    ident = int(parts[2])
    try:
        if parts[1] == "c":
            await api.confirm_failover(ident, actor=actor.username)
        else:
            await api.reject_failover(ident, actor=actor.username)
    except ApiError as exc:
        key = _FAILOVER_ERRORS.get(exc.detail) or _FAILOVER_ERRORS.get(exc.code) or ("fo_not_found" if exc.status == 404 else "api_error")
        return Toast(t(actor.lang, key), alert=True)
    key = "fo_confirmed" if parts[1] == "c" else "fo_rejected"
    return ShowScreen(Screen(t(actor.lang, key, id=ident, actor=actor.username), []), True)


async def _all_requests(api: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    while len(page := await api.list_requests(limit=500, offset=len(items))) == 500:
        items += page
    return items + page


async def _all_devices(api: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    while len(page := (await api.all_devices(limit=200, offset=len(items)))["items"]) == 200:
        items += page
    return items + page


async def _user_card(lang: str, api: Any, username: str) -> Screen:
    return user_card(lang, await api.get_user(username), await api.user_instances(username))


async def _devices(actor: Actor, api: Any, flt: str = "all", page: int = 0) -> ShowScreen:
    devices = await _all_devices(api) if actor.role == "admin" else await api.devices(actor.username)
    user = await api.get_user(actor.username)
    limit = int(user.get("config_limit", 3))
    screen = devices_screen(actor.lang, devices, flt, page, len(devices), limit, actor.role == "admin", show_limit=False)
    if actor.role != "admin":
        from html import escape
        instances = await api.user_instances(actor.username)
        quotas = [t(actor.lang, "instance_quota", instance=escape(str(i["name"]), quote=False),
                    used=i.get("devices_used") if i.get("devices_used") is not None else "—", limit="∞" if i.get("effective_device_limit") == -1 else i.get("effective_device_limit") if i.get("effective_device_limit") is not None else "—") for i in instances]
        screen = Screen(screen.text + ("\n" + "\n".join(quotas) if quotas else ""), screen.buttons, screen.table)
    return ShowScreen(screen, True)


async def begin_create(actor: Actor, api: Any, config: Config | Any, name: str | None = None) -> Result:
    instances = await api.user_instances(actor.username)
    if len(instances) > 1:
        return ShowScreen(instance_picker_screen(actor.lang, instances), True)
    instance_id = instances[0]["id"] if instances else await api.instance_id(config.bot_instance)
    return await handle_input("create", {"instance_id": instance_id}, actor, api, "", config)


async def _admin_users(api: Any) -> list[dict[str, Any]]:
    users = await api.list_users(role="admin", status="enabled")
    return [user for user in users if user.get("status") == "enabled"]


async def _admins(api: Any) -> list[dict[str, Any]]:
    return [user for user in await _admin_users(api) if user.get("tg_id")]


async def _notify_admins(
    api: Any,
    request: dict[str, Any],
    send: SendCallback,
) -> list[list[int]]:
    refs = []
    for admin in await _admins(api):
        lang = lang_from_code(admin.get("language"))
        try:
            ref = await send(admin["tg_id"], request_admin_screen(lang, request))
        except (RuntimeError, OSError):
            continue
        if ref is not None:
            refs.append([ref[0], ref[1]])
    await api.set_request_refs(int(request["id"]), refs)
    return refs


async def handle_callback(
    data: str,
    actor: Actor,
    api: Any,
    config: Config | Any = Config("", 3),
) -> Result:
    """Handle a callback, converting API errors to user-facing results."""
    try:
        if data == "menu:devices":
            return await _devices(actor, api)
        if data.startswith("fo:"):
            return await _failover(data, actor, api)
        if data == "menu:requests" or data.startswith("reqs:"):
            if actor.role != "admin": return Toast(t(actor.lang, "forbidden"), alert=True)
            _, tab, raw_page = (data.split(":") + ["pending", "0"])[:3] if data.startswith("reqs:") else ("", "pending", "0")
            page = int(raw_page)
            all_items = await _all_requests(api)
            pending = sum(item.get("status") == "pending" for item in all_items)
            items = await api.list_requests(status="pending" if tab == "pending" else None, limit=10, offset=page * 10)
            return ShowScreen(requests_screen(actor.lang, items, tab, page, len(all_items), pending), True)
        if data == "menu:users" or data.startswith("users:"):
            if actor.role != "admin": return Toast(t(actor.lang, "forbidden"), alert=True)
            flt, raw_page = data.split(":")[1:] if data.startswith("users:") else ("all", "0")
            return ShowScreen(users_screen(actor.lang, await api.list_users(), flt, int(raw_page)), True)
        if data.startswith("cinst:"):
            _, raw_id, *_ = data.split(":", 2)
            if not raw_id.isdigit():
                return Toast(t(actor.lang, "not_found"))
            instance_id = int(raw_id)
            instances = await api.user_instances(actor.username)
            if not any(instance["id"] == instance_id for instance in instances):
                return Toast(t(actor.lang, "instance_access_required"), alert=True)
            return await handle_input("create", {"instance_id": instance_id}, actor, api, "", config)
        if data.startswith("udev:"):
            if actor.role != "admin": return Toast(t(actor.lang, "forbidden"), alert=True)
            return await _devices(Actor(data.split(":",1)[1], actor.tg_id, "user", actor.lang), api)
        if data.startswith("user:"):
            if actor.role != "admin": return Toast(t(actor.lang, "forbidden"), alert=True)
            return ShowScreen(await _user_card(actor.lang, api, data[5:]), True)
        if data.startswith("ulimit:"):
            if actor.role != "admin": return Toast(t(actor.lang, "forbidden"), alert=True)
            return AskInput("user_limit", {"username": data[7:]}, t(actor.lang, "ask_default_limit"))
        if data.startswith(("dev_toggle:", "dev_del:", "dev_delok:")):
            if actor.role != "admin": return Toast(t(actor.lang, "forbidden"), alert=True)
            action, raw_id = data.split(":", 1); ident = int(raw_id)
            if action == "dev_del": return ShowScreen(device_delete_confirm(actor.lang, await api.device(ident)), True)
            device = await api.device(ident)
            if action == "dev_delok": await api.delete_device(ident)
            else: await api.patch_device(ident, enabled=not device.get("enabled"))
            return await _devices(actor, api)
        if data.startswith(("userdis:", "userena:", "urole:", "udel:", "udelok:")):
            if actor.role != "admin": return Toast(t(actor.lang, "forbidden"), alert=True)
            parts = data.split(":"); action, username = parts[0], parts[1]
            user = await api.get_user(username)
            if action == "udel": return ShowScreen(user_delete_confirm(actor.lang, username), True)
            if action == "udelok": await api.delete_user(username)
            elif action == "userdis":
                if user.get("role") == "admin": return Toast(t(actor.lang, "user_admin_protected"))
                await api.disable_user(username, by=actor.username)
            elif action == "userena": await api.enable_user(username)
            else:
                role = parts[2]
                if role == "admin" and not user.get("tg_id"): return Toast(t(actor.lang, "user_tg_required"))
                if role == "user" and user.get("role") == "admin" and sum(u.get("role") == "admin" for u in await api.list_users()) <= 1: return Toast(t(actor.lang, "user_admin_protected"))
                await api.patch_user(username, role=role)
            return ShowScreen(users_screen(actor.lang, await api.list_users(), "all", 0), True)
        if data.startswith("dev:"):
            _, flt, raw_page = data.split(":", 2)
            return await _devices(actor, api, flt, int(raw_page))
        if data == "menu" or data == "start":
            return ShowScreen(main_menu(actor.lang, actor.role), True)
        if data == "create:self":
            return await begin_create(actor, api, config)
        if data.startswith(("cfg:", "ren:", "pinfo:")):
            kind, raw_id = data.split(":", 1)
            ident = int(raw_id)
            device = await api.device(ident)
            _authorize(actor, device)
            if kind == "cfg":
                content = await api.device_config(ident)
                return SendDocument(
                    f"{device.get('name', 'device')}.conf",
                    content,
                    t(actor.lang, "config_caption"),
                )
            if kind == "ren":
                return AskInput("rename", {"id": ident}, t(actor.lang, "ask_rename"))
            return ShowScreen(device_card(actor.lang, device, actor.role == "admin"), True)
        if data == "close":
            return Toast("")
        if data == "reqlim":
            if actor.role == "admin":
                return Toast(t(actor.lang, "admin_use_limit_cmd"))
            instances = await api.user_instances(actor.username)
            if any(i.get("effective_device_limit") is None for i in instances):
                return Toast(t(actor.lang, "limit_api_incompatible"), alert=True)
            rows = [[Button(str(i.get("name", i["id"])), f"liminst:{i['id']}")] for i in instances]
            return ShowScreen(Screen(t(actor.lang, "choose_instance"), rows), True)
        if data.startswith("liminst:"):
            raw_id = data.split(":", 1)[1]
            if not raw_id.isdigit(): return Toast(t(actor.lang, "not_found"))
            instances = await api.user_instances(actor.username)
            instance = next((i for i in instances if i["id"] == int(raw_id)), None)
            if instance is None: return Toast(t(actor.lang, "instance_access_required"), alert=True)
            if instance.get("effective_device_limit") is None:
                return Toast(t(actor.lang, "limit_api_incompatible"), alert=True)
            return AskInput("limit_req", {"instance_id": instance["id"]}, t(actor.lang, "ask_limit"))
        if data.startswith("reqtoggle:"):
            return await _toggle_request_instance(data, actor, api)
        if data.startswith("reqreview:"):
            return await _review_request_selection(data, actor, api)
        if data.startswith("reqselect:"):
            return await _select_request_instances(data, actor, api)
        if data.startswith("reqapprove:"):
            return await _approve_request_selection(data, actor, api, config)
        if data.startswith("req:"):
            return await _decide_request(data, actor, api, config)
    except PermissionError:
        return Toast(t(actor.lang, "forbidden"), alert=True)
    except ApiError as exc:
        if data.startswith(("req:", "reqapprove:")) and exc.status == 409:
            return Toast(t(actor.lang, "already_processed"))
        if data.startswith("cfg:") and exc.status == 403:
            return Toast(t(actor.lang, "forbidden"), alert=True)
        return _api_error(exc, actor)
    except httpx.HTTPError:
        return Toast(t(actor.lang, "api_error"))
    return Toast("")


def _selection_callback(data: str, prefix: str) -> tuple[int, str] | None:
    parts = data.split(":")
    if len(parts) != 3 or parts[0] != prefix or not parts[1].isdigit() or not parts[2]:
        return None
    return int(parts[1]), parts[2]


async def _selection_screen(actor: Actor, api: Any, request: dict[str, Any], draft: Draft) -> Result:
    instances = await api.instances()
    return ShowScreen(request_instances_screen(actor.lang, request, instances, draft.selected, draft.revision), True)


async def _start_selection(actor: Actor, api: Any, request: dict[str, Any]) -> Result:
    if request.get("status") != "pending" or request.get("type") != "access":
        _drop_draft(actor, int(request["id"]))
        return Toast(t(actor.lang, "already_processed"))
    draft = _set_draft(actor, int(request["id"]), [])
    return await _selection_screen(actor, api, request, draft)


async def _selection_draft(actor: Actor, api: Any, ident: int, revision: str) -> tuple[Draft | None, Toast | None]:
    draft = _get_draft(actor, ident)
    if draft is None:
        try:
            request = await api.get_request(ident)
        except ApiError:
            return None, Toast(t(actor.lang, "selection_expired"), alert=True)
        if request.get("status") != "pending":
            return None, Toast(t(actor.lang, "already_processed"), alert=True)
        return None, Toast(t(actor.lang, "selection_expired"), alert=True)
    if draft.revision != revision:
        return None, Toast(t(actor.lang, "selection_changed"), alert=True)
    return draft, None


async def _select_request_instances(data: str, actor: Actor, api: Any) -> Result:
    if actor.role != "admin":
        return Toast(t(actor.lang, "forbidden"), alert=True)
    parsed = _selection_callback(data, "reqselect")
    if not parsed:
        return Toast(t(actor.lang, "not_found"))
    ident, revision = parsed
    draft, error = await _selection_draft(actor, api, ident, revision)
    if error:
        return error
    request = await api.get_request(ident)
    if request.get("status") != "pending" or request.get("type") != "access":
        _drop_draft(actor, ident)
        return Toast(t(actor.lang, "already_processed"), alert=True)
    return await _selection_screen(actor, api, request, draft)


async def _toggle_request_instance(data: str, actor: Actor, api: Any) -> Result:
    if actor.role != "admin":
        return Toast(t(actor.lang, "forbidden"), alert=True)
    parts = data.split(":")
    if len(parts) != 3 or parts[0] != "reqtoggle" or not parts[1].isdigit() or not parts[2].isdigit():
        return Toast(t(actor.lang, "not_found"))
    ident, instance_id = int(parts[1]), int(parts[2])
    draft = _get_draft(actor, ident)
    if draft is None:
        return Toast(t(actor.lang, "selection_expired"), alert=True)
    instances = await api.instances()
    if not any(int(instance["id"]) == instance_id for instance in instances):
        _drop_draft(actor, ident)
        return Toast(t(actor.lang, "not_found"), alert=True)
    selected = draft.selected
    if instance_id in selected:
        selected.remove(instance_id)
    else:
        selected.append(instance_id)
    request = await api.get_request(ident)
    if request.get("status") != "pending" or request.get("type") != "access":
        _drop_draft(actor, ident)
        return Toast(t(actor.lang, "already_processed"), alert=True)
    return await _selection_screen(actor, api, request, _set_draft(actor, ident, selected))


async def _review_request_selection(data: str, actor: Actor, api: Any) -> Result:
    if actor.role != "admin":
        return Toast(t(actor.lang, "forbidden"), alert=True)
    parsed = _selection_callback(data, "reqreview")
    if not parsed:
        return Toast(t(actor.lang, "not_found"))
    ident, revision = parsed
    draft, error = await _selection_draft(actor, api, ident, revision)
    if error:
        return error
    if not draft.selected:
        return Toast(t(actor.lang, "no_instance_selected"), alert=True)
    request = await api.get_request(ident)
    if request.get("status") != "pending" or request.get("type") != "access":
        _drop_draft(actor, ident)
        return Toast(t(actor.lang, "already_processed"), alert=True)
    instances = await api.instances()
    by_id = {int(instance["id"]): str(instance["name"]) for instance in instances}
    if any(instance_id not in by_id for instance_id in draft.selected):
        _drop_draft(actor, ident)
        return Toast(t(actor.lang, "not_found"), alert=True)
    names = [by_id[instance_id] for instance_id in draft.selected]
    return ShowScreen(request_confirm_screen(actor.lang, request, names, draft.revision), True)


async def _approve_request_selection(data: str, actor: Actor, api: Any, config: Any) -> Result:
    if actor.role != "admin":
        return Toast(t(actor.lang, "forbidden"), alert=True)
    parsed = _selection_callback(data, "reqapprove")
    if not parsed:
        return Toast(t(actor.lang, "not_found"))
    ident, revision = parsed
    draft, error = await _selection_draft(actor, api, ident, revision)
    if error:
        return error
    if not draft.selected:
        return Toast(t(actor.lang, "no_instance_selected"), alert=True)
    request = await api.get_request(ident)
    if request.get("type") != "access":
        _drop_draft(actor, ident)
        return Toast(t(actor.lang, "already_processed"), alert=True)
    try:
        await api.approve_request(
            ident,
            admin_tg_id=actor.tg_id,
            admin_username=actor.username,
            default_limit=_default_limit(config),
            instance_ids=draft.selected,
            notify=False,
        )
    except ApiError:
        _drop_draft(actor, ident)
        raise
    _drop_draft(actor, ident)
    user = await _approved_user(api, request)
    lang = lang_from_code(user.get("language") or request.get("language"))
    limit = user.get("config_limit", _default_limit(config))
    return _decision_bundle(actor, request, "approved", registration_done_screen(lang, limit))


async def _approved_user(api: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Resolve the persisted user after approval; the approve endpoint returns the request."""
    username = request.get("username") or f"user{request.get('tg_id')}"
    try:
        return await api.get_user(username)
    except ApiError:
        return {}


def _decision_bundle(actor: Actor, request: dict[str, Any], status: str, requester: Screen | str) -> ResultBundle:
    done = dict(request)
    done["status"] = status
    done["admin_username"] = actor.username
    refs = request.get("notification_refs", [])
    return ResultBundle([
        EditAdminCopies(refs, request_done_text(actor.lang, done)),
        Notify(int(request.get("tg_id", 0)), requester),
    ])


async def _decide_request(data: str, actor: Actor, api: Any, config: Any) -> Result:
    if actor.role != "admin":
        return Toast(t(actor.lang, "forbidden"), alert=True)
    parts = data.split(":")
    if len(parts) != 3 or not parts[2].isdigit():
        return Toast(t(actor.lang, "not_found"))
    _, action, raw_id = parts
    ident = int(raw_id)
    request = await api.get_request(ident)
    if action == "a":
        if request.get("type") == "access":
            return await _start_selection(actor, api, request)
        await api.approve_request(
            ident,
            admin_tg_id=actor.tg_id,
            admin_username=actor.username,
            default_limit=_default_limit(config),
            notify=False,
        )
        user = await _approved_user(api, request)
        lang = lang_from_code(user.get("language") or request.get("language"))
        from html import escape
        limit = request.get("requested_limit")
        requester_text = t(lang, "limit_approved", limit="∞" if limit == -1 else limit)
        if request.get("instance_name"):
            requester_text += "\n" + escape(str(request["instance_name"]), quote=False)
        return _decision_bundle(actor, request, "approved", requester_text)
    elif action == "d":
        await api.decline_request(
            ident,
            admin_tg_id=actor.tg_id,
            admin_username=actor.username,
        )
        from html import escape
        text = t(lang_from_code(request.get("language")), "declined")
        if request.get("type") == "limit" and request.get("instance_name"):
            text += "\n" + escape(str(request["instance_name"]), quote=False)
        return _decision_bundle(actor, request, "declined", text)
    return Toast("")


async def _request_view(actor: Actor, api: Any, tab: str, page: int) -> ShowScreen:
    all_items = await _all_requests(api)
    pending = sum(item.get("status") == "pending" for item in all_items)
    items = await api.list_requests(status="pending" if tab == "pending" else None, limit=10, offset=page * 10)
    return ShowScreen(requests_screen(actor.lang, items, tab, page, len(all_items), pending), True)


async def handle_input(
    kind: str,
    payload: dict[str, Any],
    actor: Actor,
    api: Any,
    text: str,
    config: Config | Any,
    send: SendCallback | None = None,
) -> Result:
    """Validate and apply a prompted input."""
    try:
        if kind in {"create_name", "create"}:
            result = await api.create_device(
                actor.username,
                int(payload.get("instance_id") or await api.instance_id(config.bot_instance)),
            )
            return ShowScreen(device_card(actor.lang, result), False)
        if kind == "rename":
            if not NAME.fullmatch(text):
                return Toast(t(actor.lang, "invalid_name"))
            ident = int(payload["id"])
            device = await api.device(ident)
            _authorize(actor, device)
            renamed = await api.patch_device(ident, name=text)
            return ShowScreen(device_card(actor.lang, renamed or {**device, "name": text}), False)
        if kind == "user_limit":
            if actor.role != "admin": return Toast(t(actor.lang, "forbidden"), alert=True)
            try: value = int(text)
            except ValueError: return Toast(t(actor.lang, "limit_invalid"))
            if value < -1: return Toast(t(actor.lang, "limit_invalid"))
            username = payload["username"]; await api.patch_user(username, config_limit=value)
            return ShowScreen(await _user_card(actor.lang, api, username), False)
        if kind == "limit_req":
            if actor.role == "admin":
                return Toast(t(actor.lang, "admin_use_limit_cmd"))
            try:
                requested = int(text)
            except ValueError:
                return Toast(t(actor.lang, "limit_invalid"))
            instances = await api.user_instances(actor.username)
            instance = next((i for i in instances if i["id"] == payload.get("instance_id")), None)
            if instance is None: return Toast(t(actor.lang, "instance_access_required"), alert=True)
            if instance.get("effective_device_limit") is None:
                return Toast(t(actor.lang, "limit_api_incompatible"), alert=True)
            current = int(instance["effective_device_limit"])
            if requested < -1 or current == -1 or (requested != -1 and requested <= current):
                return Toast(t(actor.lang, "limit_invalid"))
            request = await api.create_request(
                type="limit",
                tg_id=actor.tg_id,
                username=actor.username,
                first_name=None,
                last_name=None,
                requested_limit=requested,
                instance_id=instance["id"],
            )
            if send is not None:
                try:
                    await _notify_admins(api, request, send)
                except (ApiError, httpx.HTTPError, OSError):
                    pass
            return Toast(t(actor.lang, "request_sent"))
    except PermissionError:
        return Toast(t(actor.lang, "forbidden"), alert=True)
    except ApiError as exc:
        if kind == "limit_req" and exc.status == 422 and exc.code == "unsupported_instance_id":
            return Toast(t(actor.lang, "limit_api_incompatible"), alert=True)
        if exc.status == 409:
            return Toast(t(actor.lang, "name_taken" if kind in {"create", "create_name", "rename"} else "request_pending"))
        if kind in {"create", "create_name"} and exc.status == 403:
            if exc.code == "instance_access_required":
                return Toast(t(actor.lang, "instance_access_required"), alert=True)
            try:
                instances = await api.user_instances(actor.username)
                instance = next(i for i in instances if i["id"] == payload.get("instance_id"))
                return Toast(t(actor.lang, "device_limit_reached", used=instance.get("devices_used") if instance.get("devices_used") is not None else "—", limit=instance["effective_device_limit"]))
            except (ApiError, StopIteration, KeyError):
                pass
        return _api_error(exc, actor)
    except httpx.HTTPError:
        return Toast(t(actor.lang, "api_error"))
    return Toast("")


async def cmd_create(actor: Actor, api: Any, config: Config | Any, requested_name: str | None = None) -> Result:
    """Create a device using an automatically generated name."""
    return await begin_create(actor, api, config)


async def cmd_admin(command: str, args: list[str], actor: Actor, api: Any, config: Any) -> Result:
    if actor.role != "admin": return Toast(t(actor.lang, "forbidden"), alert=True)
    try:
        if command == "users" and not args: return ShowScreen(users_screen(actor.lang, await api.list_users(), "all", 0))
        if command == "requests" and not args: return await _request_view(actor, api, "pending", 0)
        if command == "limit" and len(args) == 2:
            value = int(args[1])
            if value < -1: raise ValueError
            await api.patch_user(args[0], config_limit=value)
            return ShowScreen(await _user_card(actor.lang, api, args[0]))
        if command == "deluser" and len(args) == 1: return ShowScreen(await _user_card(actor.lang, api, args[0]))
        if command in {"disable", "enable"} and len(args) == 1:
            if command == "disable": await api.disable_user(args[0], by=actor.username)
            else: await api.enable_user(args[0])
            return Toast("")
        if command == "adduser" and len(args) in {1, 2}:
            await api.ensure_user(args[0], role="user", config_limit=int(args[1]) if len(args) == 2 else config.default_config_limit)
            return Toast("")
    except (ValueError, ApiError): pass
    return Toast(t(actor.lang, "usage"))


async def cmd_givemepowers(
    tg_user: Any,
    api: Any,
    send: SendCallback,
) -> list[Result]:
    """Show a registered user their access, or file one access request without duplicates."""
    lang = lang_from_code(getattr(tg_user, "lang", None))
    username = (getattr(tg_user, "username", None) or "").lower() or None
    try:
        user = await api.resolve(tg_user.id, username, lang)
    except ApiError as exc:
        if exc.status == 404:
            user = None
        elif exc.status == 403:
            return [Toast(t(lang, "account_disabled"))]
        else:
            return [Toast(t(lang, "api_error"))]
    if user is not None:
        if user.get("status") == "disabled":
            return [Toast(t(lang, "account_disabled"))]
        try:
            devices = await api.devices(user["username"])
            history = await api.list_requests(username=user["username"], limit=5)
            instances = await api.user_instances(user["username"])
        except ApiError:
            return [Toast(t(lang, "api_error"))]
        return [ShowScreen(powers_screen(lang, user, devices, history, instances), False)]
    try:
        admins = await _admin_users(api)
    except ApiError:
        return [Toast(t(lang, "api_error"))]
    if not admins:
        return [Toast(t(lang, "no_admin"))]
    try:
        request = await api.create_request(
            type="access",
            tg_id=tg_user.id,
            username=tg_user.username,
            first_name=tg_user.first_name,
            last_name=tg_user.last_name,
        )
    except ApiError as exc:
        if exc.status == 409:
            return [Toast(t(lang, "request_pending"))]
        return [Toast(t(lang, "api_error"))]
    try:
        await _notify_admins(api, request, send)
    except (ApiError, httpx.HTTPError, OSError):
        pass
    return [Toast(t(lang, "request_sent"))]


async def handle_text(kind: str, actor: Actor, api: Any, text: str) -> Result:
    """Compatibility wrapper for the legacy text-handler call shape."""
    return await handle_input(kind, {}, actor, api, text, Config(""))
