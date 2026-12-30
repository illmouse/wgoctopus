"""Pure rendering of bot screens."""

from dataclasses import dataclass
from datetime import UTC, datetime
from html import escape
from typing import Any

from .i18n import t


@dataclass(frozen=True)
class Button:
    """An inline button."""

    label: str
    data: str


@dataclass(frozen=True)
class Screen:
    """Text and inline keyboard rows."""

    text: str
    buttons: list[list[Button]]
    table: tuple[list[str], list[list[str]]] | None = None


def _button(label: str, data: str) -> Button:
    if len(data.encode("utf-8")) > 64:
        raise ValueError("callback_data exceeds Telegram's 64-byte limit")
    return Button(label, data)


def _pager(base: str, page: int, pages: int) -> list[Button]:
    row = []
    if page > 0:
        row.append(_button("◀", f"{base}:{page - 1}"))
    if pages > 1:
        row.append(_button(f"{page + 1}/{pages}", "noop"))
    if page < pages - 1:
        row.append(_button("▶", f"{base}:{page + 1}"))
    return row if pages > 1 else []


def format_bytes(value: float | None) -> str:
    """Format byte counts using decimal units, like the reference bot."""
    try:
        amount = max(0.0, float(value or 0))
    except (TypeError, ValueError):
        amount = 0.0
    units = ("B", "KB", "MB", "GB", "TB", "PB", "EB")
    unit = 0
    while amount >= 1000 and unit < len(units) - 1:
        amount /= 1000
        unit += 1
    if unit == 0:
        return f"{int(amount)} B"
    return f"{amount:.2f} {units[unit]}"


def format_dt(value: object, with_year: bool = False) -> str:
    """Format an API timestamp as dd.mm[.yyyy] HH:MM, or an em dash."""
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return "—"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.strftime("%d.%m.%Y %H:%M" if with_year else "%d.%m %H:%M")


def handshake_age(value: str | None, now: datetime | None = None) -> str:
    """Format an ISO handshake timestamp as elapsed time."""
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return "—"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    current = now or datetime.now(UTC)
    seconds = max(0, int((current - parsed).total_seconds()))
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


def main_menu(lang: str, role: str) -> Screen:
    """Build the main navigation screen."""
    if role == "admin":
        rows = [
            [_button(t(lang, "requests_menu", count=""), "menu:requests")],
            [_button(t(lang, "devices"), "menu:devices"), _button(t(lang, "users"), "menu:users")],
            [_button(t(lang, "add"), "create:self")],
        ]
    else:
        rows = [
            [_button(t(lang, "devices"), "menu:devices"), _button(t(lang, "add"), "create:self")],
            [_button(t(lang, "limit"), "reqlim")],
        ]
    rows.append([_button(t(lang, "close"), "close")])
    return Screen(t(lang, "menu"), rows)


def instance_picker_screen(lang: str, instances: list[dict[str, Any]], name: str | None = None) -> Screen:
    rows = [[_button(item["name"], f"cinst:{item['id']}")] for item in instances]
    rows.append([_button(t(lang, "back"), "menu"), _button(t(lang, "close"), "close")])
    return Screen(t(lang, "choose_instance"), rows)


def powers_screen(lang: str, user: dict[str, Any], devices: list[dict[str, Any]],
                  requests: list[dict[str, Any]], instances: list[dict[str, Any]]) -> Screen:
    """Show a registered user's devices, per-instance quota and request history."""
    lines = [t(lang, "powers_granted")]
    if devices:
        lines.extend(f"• {device.get('name', '')}" for device in devices)
    else:
        lines.append(t(lang, "no_devices"))
    if instances:
        used = {}
        for device in devices:
            instance_id = device.get("instance_id")
            used[instance_id] = used.get(instance_id, 0) + 1
        for instance in instances:
            instance_id = int(instance["id"])
            limit = instance.get("effective_device_limit")
            lines.append(t(lang, "instance_quota", instance=escape(str(instance.get("name", "")), quote=False),
                           used=instance.get("devices_used", used.get(instance_id, 0)), limit=_display_limit(limit)))
    if requests:
        lines.extend(["", t(lang, "your_requests")])
        for request in requests:
            status = request.get("status", "pending")
            icon = REQUEST_ICONS.get(status, "⏳")
            shown_limit = _display_limit(request.get("requested_limit"))
            limit_text = f" · {escape(str(request.get('instance_name') or '—'), quote=False)} → {shown_limit}" if request.get("type") == "limit" else ""
            raw_admin = request.get("admin_username")
            admin = f" · @{escape(str(raw_admin), quote=False)}" if raw_admin else ""
            lines.append(t(
                lang, "request_row", id=request["id"], icon=icon,
                status=t(lang, "request_status_" + status),
                kind=t(lang, "request_" + request.get("type", "access")),
                username=escape(_request_identity(request), quote=False),
                limit=limit_text, date=format_dt(request.get("requested_at")), admin=admin,
            ))
    rows = [
        [_button(t(lang, "devices"), "menu:devices")],
        [_button(t(lang, "open_menu"), "menu")],
        [_button(t(lang, "close"), "close")],
    ]
    return Screen("\n".join(lines), rows)


def request_instances_screen(lang: str, request: dict[str, Any], instances: list[dict[str, Any]],
                             selected: list[int], revision: str) -> Screen:
    """Select the instances an approved registration should receive."""
    ident = request["id"]
    lines = [t(lang, "request_instances_title", id=ident,
               user=escape(_request_identity(request), quote=False))]
    rows = []
    for instance in instances:
        instance_id = int(instance["id"])
        mark = "✅" if instance_id in selected else "☐"
        rows.append([_button(f"{mark} {instance['name']}", f"reqtoggle:{ident}:{instance_id}")])
    if not instances or not selected:
        lines.append(t(lang, "select_one_instance"))
    else:
        rows.append([_button(t(lang, "review_selection"), f"reqreview:{ident}:{revision}")])
    rows.append([_button(t(lang, "back"), "reqs:pending:0"), _button(t(lang, "close"), "close")])
    return Screen("\n".join(lines), rows)


def request_confirm_screen(lang: str, request: dict[str, Any], names: list[str], revision: str) -> Screen:
    """Final confirmation before a registration approval is applied."""
    ident = request["id"]
    text = t(lang, "approve_registration_q", id=ident,
             user=escape(_request_identity(request), quote=False),
             instances=escape(", ".join(names), quote=False))
    rows = [
        [_button(t(lang, "confirm_approval"), f"reqapprove:{ident}:{revision}")],
        [_button(t(lang, "back"), f"reqselect:{ident}:{revision}"), _button(t(lang, "close"), "close")],
    ]
    return Screen(text, rows)


def registration_done_screen(lang: str, limit: Any) -> Screen:
    """Notify a requester that registration was approved."""
    text = t(lang, "registered", limit=_display_limit(limit)) + "\n" + t(lang, "start_hint")
    return Screen(text, [[_button(t(lang, "open_menu"), "menu")]])


REQUEST_ICONS = {"pending": "⏳", "approved": "✅", "declined": "❌"}


def _request_identity(request: dict[str, Any]) -> str:
    """Return a plain-text username, full name, or Telegram id for a request."""
    username = request.get("username")
    if username:
        return "@" + str(username)
    full_name = " ".join(part for part in (request.get("first_name"), request.get("last_name")) if part)
    if full_name:
        return full_name
    tg_id = request.get("tg_id")
    return f"id {tg_id}" if tg_id not in (None, "") else "—"


def _display_limit(value: Any) -> str:
    if value is None:
        return "—"
    return "∞" if value == -1 else str(value)


def requests_screen(lang: str, requests: list[dict[str, Any]], tab: str, page: int, total: int, pending: int) -> Screen:
    """Build the request history (table) or the pending list (action rows)."""
    pages = max(1, ((pending if tab == "pending" else total) + 9) // 10)
    page = max(0, min(page, pages - 1))
    rows = [[_button(t(lang, "requests_all", count=total), "reqs:all:0"), _button(t(lang, "requests_pending", count=pending), "reqs:pending:0")]]
    lines = []
    cells = []
    for request in requests:
        status = request.get("status", "pending")
        kind = request.get("type", "access")
        icon = REQUEST_ICONS.get(status, "⏳")
        actor = _request_identity(request)
        if kind == "limit":
            actor += " · " + str(request.get("instance_name") or "—")
        username = escape(actor, quote=False)
        shown_limit = _display_limit(request.get("requested_limit"))
        date = format_dt(request.get("requested_at"))
        raw_admin = request.get("admin_username")
        admin = f" · @{escape(str(raw_admin), quote=False)}" if raw_admin else ""
        limit_text = f" → {shown_limit}" if kind == "limit" and request.get("requested_limit") is not None else ""
        lines.append(t(lang, "request_row", id=request["id"], icon=icon, status=t(lang, "request_status_" + status), kind=t(lang, "request_" + kind), username=username, limit=limit_text, date=date, admin=admin))
        limit_cell = f"→ {shown_limit}" if kind == "limit" else "—"
        cells.append([f"#{request['id']}", actor, t(lang, "request_" + kind), limit_cell, f"{icon} {t(lang, 'request_status_' + status)}", f"@{raw_admin}" if raw_admin else "—", date])
        if tab == "pending" and status == "pending":
            action_label = f"#{request['id']} {'🔑' if kind == 'access' else '📈'} {actor}"
            if kind == "limit" and request.get("requested_limit") is not None:
                action_label += f" → {shown_limit}"
            legacy = kind == "limit" and request.get("instance_id") is None
            if legacy:
                lines.append(t(lang, "legacy_limit_request"))
            actions = [_button(action_label, "noop")]
            if not legacy:
                actions.append(_button(t(lang, "approve"), f"req:a:{request['id']}"))
            actions.append(_button(t(lang, "decline_button"), f"req:d:{request['id']}"))
            rows.append(actions)
    pager = _pager(f"reqs:{tab}", page, pages)
    if pager:
        rows.append(pager)
    rows.append([_button(t(lang, "back"), "menu"), _button(t(lang, "close"), "close")])
    if not requests:
        return Screen(t(lang, "none_requests"), rows)
    title = t(lang, "requests_title_pending" if tab == "pending" else "requests_title_all", pending=pending)
    if tab == "pending":
        legacy_hint = any(r.get("type") == "limit" and r.get("status", "pending") == "pending" and r.get("instance_id") is None for r in requests)
        return Screen(title + ("\n" + t(lang, "legacy_limit_request") if legacy_hint else ""), rows)
    headers = [t(lang, key) for key in ("th_id", "th_user", "th_request", "th_limit", "th_status", "th_by", "th_date")]
    return Screen(title + "\n" + "\n".join(lines), rows, (headers, cells))


def devices_screen(
    lang: str,
    devices: list[dict[str, Any]],
    flt: str,
    page: int,
    used: int,
    limit: int,
    show_owner: bool = False,
    show_limit: bool = True,
) -> Screen:
    """Build a filtered and paginated device list."""
    predicates = {
        "active": lambda device: bool(device.get("active")),
        "enabled": lambda device: bool(device.get("enabled")),
        "disabled": lambda device: not device.get("enabled"),
    }
    selected = [device for device in devices if flt not in predicates or predicates[flt](device)]
    pages = max(1, (len(selected) + 7) // 8)
    page = max(0, min(page, pages - 1))
    rows = [[_button(t(lang, key), f"dev:{key}:0") for key in ("all", "active", "enabled", "disabled")]]
    for device in selected[page * 8 : page * 8 + 8]:
        name = str(device.get("name", ""))
        age = handshake_age(device.get("latest_handshake_at"))
        dot = "🔴" if not device.get("enabled") else "🟢" if device.get("active") else "⚪"
        label = f"{dot} {name} · {age}"
        if show_owner:
            label += f" · {device.get('owner', '')}"
        rows.append([_button(label, f"pinfo:{device['id']}")])
    pager = _pager(f"dev:{flt}", page, pages)
    if pager:
        rows.append(pager)
    rows.append([_button(t(lang, "close"), "close")])
    shown_limit = "∞" if limit == -1 else str(limit)
    text = t(lang, "devices_title", filter=t(lang, flt), count=len(selected), page=page + 1, pages=pages)
    if not show_owner and show_limit:
        text += "\n" + t(lang, "your_device_limit", used=used, limit=shown_limit)
    if not selected:
        text += "\n" + t(lang, "no_devices_filter", filter=t(lang, flt))
    return Screen(text, rows)


def device_card(lang: str, device: dict[str, Any], can_manage_state: bool = False) -> Screen:
    """Build a device details card."""
    ident = device["id"]
    status = t(lang, "status_on" if device.get("enabled") else "status_off")
    activity = t(lang, "activity_on" if device.get("active") else "activity_off")
    handshake_at = device.get("latest_handshake_at")
    handshake = t(lang, "never")
    if handshake_at:
        shown_at = format_dt(handshake_at)
        age = handshake_age(handshake_at)
        if shown_at != "—" and age != "—":
            handshake = t(lang, "handshake_value", time=shown_at, age=age)
    raw_owner = device.get("owner")
    owner_line = t(lang, "owner_line", owner=escape(str(raw_owner), quote=False)) if raw_owner else ""
    text = t(
        lang,
        "device",
        name=escape(str(device.get("name", "")), quote=False),
        owner_line=owner_line,
        status=status,
        activity=activity,
        ip=escape(str(device.get("allowed_ip", "—")), quote=False),
        created=format_dt(device.get("created_at"), with_year=True),
        handshake=handshake,
        rx=format_bytes(device.get("rx")),
        tx=format_bytes(device.get("tx")),
    )
    rows = [[_button(t(lang, "download"), f"cfg:{ident}")], [_button(t(lang, "rename"), f"ren:{ident}")]]
    if can_manage_state:
        action = "toggle_off" if device.get("enabled") else "toggle_on"
        rows.append([_button(t(lang, action), f"dev_toggle:{ident}"), _button(t(lang, "delete"), f"dev_del:{ident}")])
    rows.append([_button(t(lang, "back"), "menu:devices"), _button(t(lang, "close"), "close")])
    return Screen(text, rows)


def device_delete_confirm(lang: str, device: dict[str, Any]) -> Screen:
    """Ask before deleting a device."""
    ident = device["id"]
    text = t(lang, "delete_device_q", name=escape(str(device.get("name", "")), quote=False))
    return Screen(text, [[_button(t(lang, "confirm"), f"dev_delok:{ident}"), _button(t(lang, "cancel"), f"pinfo:{ident}")]])


def users_screen(lang: str, users: list[dict[str, Any]], flt: str, page: int) -> Screen:
    filtered = [u for u in users if flt == "all" or (u.get("status") == ("enabled" if flt == "enabled" else "disabled"))]
    filtered.sort(key=lambda u: (u.get("role") != "admin", str(u.get("username", "")).lower()))
    pages = max(1, (len(filtered) + 7) // 8)
    page = max(0, min(page, pages - 1))
    rows = [[_button(t(lang, key), f"users:{key}:{0}") for key in ("all", "enabled", "disabled")]]
    for user in filtered[page * 8:page * 8 + 8]:
        name = str(user.get("username", ""))
        icon = "⛔" if user.get("status") == "disabled" else "👑" if user.get("role") == "admin" else "👤"
        if len(f"user:{name}".encode()) <= 64:
            rows.append([_button(f"{icon} {name}", f"user:{name}")])
    pager = _pager(f"users:{flt}", page, pages)
    if pager:
        rows.append(pager)
    rows.append([_button(t(lang, "back"), "menu"), _button(t(lang, "close"), "close")])
    text = t(lang, "users_title", filter=t(lang, flt), total=len(filtered), page=page + 1, pages=pages)
    if not filtered:
        text += "\n" + t(lang, "no_users_filter", filter=t(lang, flt))
    return Screen(text, rows)


def user_card(lang: str, user: dict[str, Any], instances: list[dict[str, Any]]) -> Screen:
    name = str(user.get("username", ""))
    limit = user.get("config_limit", 3)
    disabled = user.get("status") == "disabled"
    text = t(lang, "user_card", username=escape(name), role=escape(str(user.get("role", "user"))),
             limit=_display_limit(limit),
             tg_id=user.get("tg_id") or "pending", status=t(lang, "status_off" if disabled else "status_on"))
    for instance in instances:
        text += "\n" + t(lang, "instance_quota", instance=escape(str(instance["name"]), quote=False),
                             used=instance["devices_used"], limit=_display_limit(instance["effective_device_limit"]))
    rows = []
    if len(f"udev:{name}".encode()) <= 64:
        toggle = _button(t(lang, "userena" if disabled else "userdis"), f"{'userena' if disabled else 'userdis'}:{name}")
        role = f"urole:{name}:user" if user.get("role") == "admin" else f"urole:{name}:admin"
        role_label = t(lang, "demote" if user.get("role") == "admin" else "promote")
        rows.append([_button(t(lang, "user_devices"), f"udev:{name}")])
        rows.append([_button(t(lang, "user_limit"), f"ulimit:{name}"), toggle])
        rows.append([_button(t(lang, "udel"), f"udel:{name}"), _button(role_label, role)])
    rows.append([_button(t(lang, "back"), "menu:users"), _button(t(lang, "close"), "close")])
    return Screen(text, rows)


def user_delete_confirm(lang: str, name: str) -> Screen:
    """Ask before deleting a user."""
    text = t(lang, "delete_user_q", name=escape(name, quote=False))
    return Screen(text, [[_button(t(lang, "confirm"), f"udelok:{name}"), _button(t(lang, "cancel"), f"user:{name}")]])



def request_admin_screen(lang: str, request: dict[str, Any]) -> Screen:
    """Build an administrator request message."""
    ident = request["id"]
    user = escape(_request_identity(request), quote=False)
    if request.get("type") == "limit":
        user += " · " + escape(str(request.get("instance_name") or "—"), quote=False)
        text = t(
            lang,
            "limit_request_admin",
            id=ident,
            user=user,
            current=_display_limit(request.get("previous_limit")),
            requested=_display_limit(request.get("requested_limit")),
        )
    else:
        name = " ".join(
            part for part in (request.get("first_name"), request.get("last_name")) if part
        ) or "—"
        text = t(
            lang,
            "access_request_admin",
            id=ident,
            user=user,
            name=escape(str(name), quote=False),
        )
    legacy = request.get("type") == "limit" and request.get("status", "pending") == "pending" and request.get("instance_id") is None
    if legacy:
        text += "\n" + t(lang, "legacy_limit_request")
    buttons = [[] if legacy else [_button(t(lang, "approve"), f"req:a:{ident}")]]
    buttons[0].append(_button(t(lang, "decline_button"), f"req:d:{ident}"))
    return Screen(text, buttons)


def request_done_text(lang: str, request: dict[str, Any]) -> str:
    """Build the final text for edited admin copies."""
    return t(
        lang,
        "request_done_admin",
        id=request["id"],
        status=escape(str(request.get("status", "processed")), quote=False),
        by=escape(str(request.get("admin_username", "")), quote=False),
    )
