import pytest

from wgoctopus_bot.notifications import deliver_once
from wgoctopus_bot.router import Actor, handle_input


@pytest.mark.asyncio
async def test_limit_request_notifies_admins_and_stores_refs():
    class Api:
        async def user_instances(self, username):
            return [{"id": 1, "name": "test", "effective_device_limit": 2}]

        async def create_request(self, **data):
            return {"id": 7, "previous_limit": 2, **data}

        async def list_users(self, **kwargs):
            return [{"status": "enabled", "tg_id": 10}, {"status": "enabled", "tg_id": 11}]

        async def set_request_refs(self, ident, refs):
            self.refs = ident, refs

    api = Api()
    sent = []

    async def send(tg_id, screen):
        sent.append((tg_id, screen.text))
        return tg_id, 99

    await handle_input("limit_req", {"instance_id": 1}, Actor("alice", 1, "user"), api, "5", None, send)
    assert [item[0] for item in sent] == [10, 11]
    assert all("Limit request" in item[1] for item in sent)
    assert api.refs == (7, [[10, 99], [11, 99]])


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,expected", [("limit_approved", "Limit request approved"), ("limit_declined", "Request declined")])
async def test_limit_decision_delivered_and_acknowledged(kind, expected):
    class Api:
        async def claim_notifications(self, limit=1):
            return [{"id": 1, "tg_id": 101, "kind": kind, "payload": {"limit": 5}, "language": "en", "attempts": 1}]

        async def ack_notification(self, ident, **result):
            self.ack = ident, result

    class Bot:
        async def send_message(self, tg_id, text, **kwargs):
            self.message = tg_id, text

    api, bot = Api(), Bot()
    assert await deliver_once(api, bot) == 1
    assert bot.message[0] == 101 and expected in bot.message[1]
    assert api.ack == (1, {"attempts": 1, "ok": True})


@pytest.mark.asyncio
async def test_unlimited_outbox_notification():
    class Api:
        async def claim_notifications(self, limit=1):
            return [{"id": 1, "tg_id": 101, "kind": "limit_approved", "payload": {"limit": -1}, "language": "en", "attempts": 1}]
        async def ack_notification(self, ident, **result):
            pass

    class Bot:
        async def send_message(self, tg_id, text, **kwargs):
            self.text = text

    bot = Bot()
    assert await deliver_once(Api(), bot) == 1
    assert "∞" in bot.text and "-1" not in bot.text


def test_legacy_request_only_offers_decline():
    from wgoctopus_bot.screens import request_admin_screen, requests_screen

    request = {"id": 3, "type": "limit", "status": "pending", "instance_id": None, "tg_id": 1, "requested_limit": 5}
    for screen in (request_admin_screen("en", request), requests_screen("en", [request], "pending", 0, 1, 1)):
        assert "submit a new one" in screen.text
        actions = [button.data for row in screen.buttons for button in row]
        assert "req:d:3" in actions and "req:a:3" not in actions


def test_quota_screens_show_effective_instance_limits():
    from wgoctopus_bot.screens import powers_screen, user_card

    user = {"username": "alice", "config_limit": 3, "device_count": 9}
    instances = [
        {"id": 1, "name": "one", "devices_used": 2, "effective_device_limit": 7},
        {"id": 2, "name": "two", "devices_used": 1, "effective_device_limit": -1},
    ]
    card = user_card("en", user, instances).text
    assert "Default limit" in card and "9/3" not in card
    assert "2/7" in card and "1/∞" in card
    powers = powers_screen("en", user, [], [], instances).text
    assert "2/7" in powers and "1/∞" in powers
    empty = powers_screen("en", user, [{"name": "old"}], [], []).text
    assert "1/3" not in empty and "device limit" not in empty.lower()
