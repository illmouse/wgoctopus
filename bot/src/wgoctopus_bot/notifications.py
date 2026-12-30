"""Deliver approved-registration messages queued by the orchestrator.

The bot owns the Telegram token and polls the orchestrator outbox over the
existing authenticated API channel. Each claimed row is acknowledged after the
send attempt so a permanently blocked recipient is closed instead of blocking
later recipients.
"""

import asyncio
import logging
from html import escape

import httpx
from telegram import InlineKeyboardButton, InlineKeyboardMarkup
from telegram.error import BadRequest, Forbidden, TelegramError

from .api import ApiError
from .i18n import lang_from_code, t
from .screens import Screen, registration_done_screen

logger = logging.getLogger(__name__)

_PERMANENT_MARKERS = (
    "chat not found",
    "user is deactivated",
    "bot was blocked",
    "peer_id_invalid",
    "chat_id is empty",
)


def _permanent(exc: TelegramError) -> bool:
    if isinstance(exc, Forbidden):
        return True
    if isinstance(exc, BadRequest):
        message = str(exc).lower()
        return any(marker in message for marker in _PERMANENT_MARKERS)
    return False


def _markup(screen) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(button.label, callback_data=button.data) for button in row]
        for row in screen.buttons
    ])


async def _ack(api, notification_id: int, **result) -> bool:
    try:
        await api.ack_notification(notification_id, **result)
        return True
    except (ApiError, httpx.HTTPError, OSError) as exc:
        logger.warning("Notification acknowledgement failed: %s", type(exc).__name__)
        return False


async def deliver_once(api, bot, limit: int = 1) -> int:
    """Send one small batch of due notifications and acknowledge each result.

    The default batch is one so the lease comfortably covers a sequential send
    even if the Telegram request is slow.
    """
    delivered = 0
    for row in await api.claim_notifications(limit=limit):
        language = lang_from_code(row.get("language"))
        payload = row.get("payload") or {}
        kind = row.get("kind", "access_approved")
        if kind == "access_approved":
            screen = registration_done_screen(language, payload.get("limit"))
        elif kind == "limit_approved":
            screen = Screen(t(language, "limit_approved", limit="∞" if payload.get("limit") == -1 else payload.get("limit")), [])
        elif kind == "limit_declined":
            screen = Screen(t(language, "declined"), [])
        else:
            await _ack(api, row["id"], attempts=int(row["attempts"]), ok=False,
                       error="unknown notification kind", permanent=True)
            continue
        if kind in {"limit_approved", "limit_declined"} and payload.get("instance_name"):
            screen = Screen(screen.text + "\n" + escape(str(payload["instance_name"]), quote=False), screen.buttons)
        try:
            await bot.send_message(
                int(row["tg_id"]), screen.text, parse_mode="HTML", reply_markup=_markup(screen),
            )
        except TelegramError as exc:
            await _ack(api, row["id"], attempts=int(row["attempts"]), ok=False,
                       error=type(exc).__name__, permanent=_permanent(exc))
            continue
        if await _ack(api, row["id"], attempts=int(row["attempts"]), ok=True):
            delivered += 1
    return delivered


async def run_delivery(api, bot, interval: float = 5) -> None:
    """Poll the outbox forever; network and process failures are retried by the outbox."""
    backoff = interval
    while True:
        try:
            await deliver_once(api, bot)
            backoff = interval
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - keep the bot alive across transient failures
            logger.warning("Notification delivery failed: %s", type(exc).__name__)
            backoff = min(backoff * 2, 60)
        await asyncio.sleep(backoff)
