import pytest

from wgoctopus_bot.notifications import deliver_once
from wgoctopus_bot.router import Actor, handle_input


@pytest.mark.asyncio
async def test_limit_request_notifies_admins_and_stores_refs():
    class Api:
        async def get_user(self, username):
            return {"config_limit": 2}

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

    await handle_input("limit_req", {}, Actor("alice", 1, "user"), api, "5", None, send)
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
