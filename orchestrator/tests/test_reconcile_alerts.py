"""Exercise reconcile events through the real fleet-alert dispatcher and transport."""

import asyncio
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.alerts import AlertDispatcher, TelegramNotifier
from wgoctopus_orch.models import AlertState, Event, Node
from wgoctopus_orch.reconciler import Reconciler


def add_node(session, name="edge<&>_*"):
    node = Node(id=4, name=name, ssh_host="localhost", ssh_user="root",
                mgmt_mode="direct", agent_token_enc="secret-token")
    session.add(node)
    session.add(AlertState(key="last_event_id", value="0"))
    session.commit()
    return node


async def dispatch(factory):
    payloads = []

    def respond(request):
        import json
        payloads.append(json.loads(request.content))
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        notifier = TelegramNotifier("fake-token", "123", client=client)
        dispatcher = AlertDispatcher(factory, notifier, delay_seconds=0)
        await dispatcher.poll_once()
    return payloads


@pytest.mark.parametrize("mutation", ["unchanged", "renamed", "deleted"])
def test_reconcile_exception_to_telegram(session, mutation):
    node = add_node(session)
    factory = sessionmaker(bind=session.get_bind())

    def broken_transport(node):
        raise ValueError("secret-token https://host/?token=credential [Interface] PrivateKey=secret")

    reconciler = Reconciler(factory, broken_transport, SimpleNamespace(
        reconcile_max_backoff=300, reconcile_blocked_recheck=60))
    asyncio.run(reconciler._one(node.id))
    session.expire_all()
    event = session.scalar(select(Event).where(Event.kind == "reconcile.error"))
    assert event.subject == "4"
    assert event.data == {"node_name": "edge<&>_*", "error_kind": "ValueError"}
    if mutation == "renamed":
        node.name = "new-name"
    elif mutation == "deleted":
        session.delete(node)
    session.commit()

    payload, = asyncio.run(dispatch(factory))
    assert "[WARNING] Reconcile error: edge<&>_* (node ID: 4); reason: ValueError\n" in payload["text"]
    # No parse mode: HTML/Markdown metacharacters must arrive literally, once.
    assert "parse_mode" not in payload
    assert "secret" not in payload["text"]
    assert "credential" not in payload["text"]


@pytest.mark.parametrize("kind", ["reconcile.error", "node.unreachable", "node.recovered",
                                  "node.blocked", "node.drift"])
@pytest.mark.parametrize("missing", [False, True])
def test_old_node_alerts_resolve_name_and_keep_id(session, kind, missing):
    node = add_node(session)
    if missing:
        session.delete(node)
    session.add(Event(kind=kind, subject="4", data=None))
    session.commit()
    payload, = asyncio.run(dispatch(sessionmaker(bind=session.get_bind())))
    expected = "Unknown node" if missing else "edge<&>_*"
    assert f"{expected} (node ID: 4)" in payload["text"]
    assert "reason:" not in payload["text"]


@pytest.mark.parametrize("data", [
    {"node_name": None, "error_kind": "TimeoutError"},
    {"node_name": "   ", "error_kind": "ValueError"},
    {"node_name": {"invalid": True}, "error_kind": "ValueError"},
    {"error_kind": "token=secret", "error": "secret", "reason": "secret"},
])
def test_missing_names_and_safe_reasons(session, data):
    add_node(session)
    session.add(Event(kind="reconcile.error", subject="4", data=data))
    session.commit()
    payload, = asyncio.run(dispatch(sessionmaker(bind=session.get_bind())))
    assert "edge<&>_* (node ID: 4)" in payload["text"]
    assert "secret" not in payload["text"]
    reason = data["error_kind"]
    if reason in {"ValueError", "TimeoutError"}:
        assert f"reason: {reason}" in payload["text"]


def test_snapshot_needs_no_node_lookup(session):
    class NoLookup:
        def scalar(self, query):
            pytest.fail("Snapshot must not need a node lookup")

    dispatcher = AlertDispatcher(None, None)
    event = Event(kind="reconcile.error", subject="4",
                  data={"node_name": "edge\n<&>_*", "error_kind": "ValueError"})
    assert dispatcher._label(NoLookup(), event) == (
        "edge <&>_* (node ID: 4)", "; reason: ValueError")


@pytest.mark.parametrize("subject", ["", "deleted-id", "\u00b2"])
def test_legacy_invalid_subject_does_not_break_delivery(session, subject):
    session.add(AlertState(key="last_event_id", value="0"))
    session.add(Event(kind="reconcile.error", subject=subject, data={}))
    session.commit()
    payload, = asyncio.run(dispatch(sessionmaker(bind=session.get_bind())))
    assert f"Unknown node (node ID: {subject or 'unknown'})" in payload["text"]
