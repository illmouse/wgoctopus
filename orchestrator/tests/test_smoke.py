"""Fast component smoke checks for the orchestrator.

These are the only orchestrator tests kept for CI: fresh migrations/startup
readiness/auth, one fake-agent convergence, and the operator bulk peer-delete
UI path (including the instance deletion guard).
"""

import asyncio
import base64
import html
import json
import re
import threading
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import bot_notifications, events_retention, service, service_users, webauth
from wgoctopus_orch.api import create_app
from wgoctopus_orch.config import Settings
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.metrics import render_metrics
from wgoctopus_orch.models import (
    AlertState,
    Event,
    EventSummary,
    FailoverProposal,
    TelegramNotification,
    User,
    UserRequest,
)
from wgoctopus_orch.provision import ProvisionRunner
from wgoctopus_orch.push import PushOutcome, PushStatus
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.transport import DirectHttpTransport

PW = "long-enough-password"
BEARER = {"Authorization": "Bearer test-admin-token"}
TOKEN = "tok-0123456789abcdef"


class RecordingReconciler:
    def __init__(self):
        self.kicks = []
        self.dangerous = []
        self.statuses = {}
        self.scrapes_data = {}
        self._kick = asyncio.Event()

    def kick(self, node_id, **kwargs):
        self.kicks.append((node_id, kwargs))

    def status(self):
        return self.statuses

    def scrapes(self):
        return self.scrapes_data

    async def apply_dangerous(self, node_id):
        self.dangerous.append(node_id)
        return PushOutcome(PushStatus.OK, revision=3)

    async def run(self, stop):
        await stop.wait()


def build(tmp_path, crypto, monkeypatch):
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "test-admin-token")
    monkeypatch.setenv("WGOCTOPUS_WEB_COOKIE_SECURE", "false")
    url = f"sqlite:///{tmp_path / 'web.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    app = create_app(session_factory=sessions, reconciler=RecordingReconciler(),
                     crypto=crypto, migrate=False)
    return app, sessions, engine


def login(client, user="admin", password=PW):
    return client.post("/auth/login", json={"username": user, "password": password})


@pytest.fixture
def ui(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
        webauth.create_account(s, "ops", PW, "operator")
    with TestClient(app, follow_redirects=False) as client:
        yield client, sessions
    engine.dispose()


def add_node(client, name="n1"):
    body = {"name": name, "ssh_host": "127.0.0.1", "ssh_user": "root", "agent_token": TOKEN}
    response = client.post("/v1/nodes", json=body, headers=BEARER)
    assert response.status_code == 201, response.text
    return response.json()


def make_instance(client, name="wg0", endpoint="vpn.example.org", index=0):
    body = {"name": name, "listen_port": 51820 + index, "address": f"10.0.{index}.1/29"}
    if endpoint:
        body["endpoint_host"] = endpoint
    instance = client.post("/v1/instances", json=body, headers=BEARER).json()
    node_a, node_b = add_node(client, f"{name}-a"), add_node(client, f"{name}-b")
    for node, role in ((node_a, "active"), (node_b, "standby")):
        assert client.put(f"/v1/instances/{instance['id']}/placements/{node['id']}",
                          json={"role": role}, headers=BEARER).status_code == 200
    return instance, node_a, node_b


def add_peer(client, iid, name, owner=None):
    response = client.post(f"/v1/instances/{iid}/peers",
                           json={"name": name, "owner": owner}, headers=BEARER)
    assert response.status_code == 201, response.text
    return response.json()


def csrf_of(client):
    return {"X-CSRF-Token": client.get("/auth/me").json()["csrf_token"]}


def test_node_address_scan_empty_and_permissions(ui, monkeypatch):
    client, sessions = ui
    with sessions.begin() as s:
        webauth.create_account(s, "viewer", PW, "viewer")
    node_id = add_node(client)["id"]
    scan_url = f"/ui/nodes/{node_id}/addresses/scan"
    calls = []

    async def scan_addresses(self, node_id):
        calls.append(node_id)
        return {"warnings": [], "unregistered": [{"address": "198.51.100.10",
                "prefix_len": 24, "interface": "eth0", "mode": "static"}]}

    monkeypatch.setattr(ProvisionRunner, "scan_addresses", scan_addresses)
    assert login(client).status_code == 200
    page = client.get(f"/ui/nodes/{node_id}")
    assert page.status_code == 200 and scan_url in page.text
    assert client.post(scan_url).status_code == 403
    response = client.post(scan_url, headers=csrf_of(client))
    assert response.status_code == 200
    assert "198.51.100.10/24" in response.text
    assert f"/ui/nodes/{node_id}/addresses/discovered" in response.text
    assert calls == [node_id]

    for role in ("ops", "viewer"):
        assert login(client, role).status_code == 200
        page = client.get(f"/ui/nodes/{node_id}")
        assert page.status_code == 200 and scan_url not in page.text
        assert client.post(scan_url, headers=csrf_of(client)).status_code == 403
    assert calls == [node_id]


def test_setup_mode_liveness_does_not_open_api(tmp_path, crypto, monkeypatch):
    monkeypatch.delenv("WGOCTOPUS_API_TOKEN", raising=False)
    monkeypatch.setenv("WGOCTOPUS_DATA_DIR", str(tmp_path))
    url = f"sqlite:///{tmp_path / 'setup.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    app = create_app(session_factory=sessions, reconciler=RecordingReconciler(),
                     crypto=crypto, migrate=False)
    try:
        with TestClient(app, follow_redirects=False) as client:
            assert app.state.setup.active
            assert client.get("/livez").json() == {"status": "ok"}
            assert client.get("/healthz").status_code == 200
            assert client.get("/readyz").status_code == 200
            assert client.get("/v1/instances").json() == {"error": "setup_required"}
            assert client.get("/ui").status_code == 303
    finally:
        engine.dispose()


def test_fresh_db_startup_readiness_and_auth(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
    with TestClient(app, follow_redirects=False) as client:
        assert client.get("/livez").json() == {"status": "ok"}
        assert client.get("/healthz").json() == {"status": "ok"}
        assert client.get("/readyz").json() == {"status": "ready"}
        assert client.get("/v1/instances").status_code == 401
        assert client.get("/v1/instances", headers=BEARER).status_code == 200
        response = login(client)
        assert response.status_code == 200
        assert response.json()["role"] == "admin" and response.json()["csrf_token"]
        assert client.get("/ui/instances").status_code == 200
    engine.dispose()


@pytest.mark.asyncio
async def test_fake_agent_normal_reconcile(session, fake_agent_factory, crypto):
    agent, = await fake_agent_factory()
    node = service.create_node(session, "smoke", "127.0.0.1", "test", agent_port=agent.port,
                               agent_token=agent.token, crypto=crypto)
    instance = service.create_instance(session, "wg0", 12000, "10.0.0.1/24", crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    service.add_peer(session, instance.id, "peer", crypto=crypto)
    settings = Settings(transport="direct")
    transport = DirectHttpTransport(settings, crypto=crypto)
    sessions = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    reconciler = Reconciler(sessions, lambda _: transport, settings, crypto=crypto)
    results = await reconciler.reconcile_once()
    assert results and all(result.status == PushStatus.OK for result in results.values())
    assert any(request[0] == "PUT" for request in agent.requests)


def test_peer_bulk_delete_subset_audit_and_instance_guard(ui):
    client, sessions = ui
    instance, _, _ = make_instance(client)
    iid = instance["id"]
    first = add_peer(client, iid, "first")
    second = add_peer(client, iid, "second")
    third = add_peer(client, iid, "third")
    login(client, "ops")
    page = client.get(f"/ui/instances/{iid}")
    assert "data-peer-bulk" in page.text and 'name="peer_ids"' in page.text
    assert 'data-select-all="#peer-rows"' in page.text
    assert '<th scope="col" class="w-1">Select</th>' in page.text
    assert 'data-label="Select"' in page.text
    assert 'data-select-all="#peer-rows"' not in page.text.split("<thead>")[1].split("</thead>")[0] and "Delete selected" in page.text
    assert 'name="offset"' in page.text and "Selection applies to rows on this page only." in page.text
    token = {"_csrf": csrf_of(client)["X-CSRF-Token"]}
    assert client.post(f"/ui/instances/{iid}/peers/delete",
                       data={"peer_ids": [first["id"]]}).status_code == 403
    empty = client.post(f"/ui/instances/{iid}/peers/delete", data=token)
    assert empty.status_code == 400 and "Select at least one peer" in empty.text
    assert client.post(f"/ui/instances/{iid}/peers/delete",
                       data={**token, "peer_ids": ["not-an-id"]}).status_code == 400
    kicks = len(client.app.state.reconciler.kicks)
    response = client.post(f"/ui/instances/{iid}/peers/delete",
                           data={**token, "peer_ids": [first["id"], third["id"], first["id"]]})
    assert response.status_code == 303
    assert "tab=peers" in response.headers["location"] and "deleted=2" in response.headers["location"]
    remaining = client.get(f"/v1/instances/{iid}/peers", headers=BEARER).json()
    assert [peer["id"] for peer in remaining] == [second["id"]]
    assert len(client.app.state.reconciler.kicks) > kicks
    refreshed = client.get(response.headers["location"])
    assert "second" in refreshed.text and "third" not in refreshed.text and "2 peer(s) deleted" in refreshed.text
    with sessions() as s:
        deleted = s.scalars(select(Event).where(Event.kind == "web.peer_delete")).all()
        assert sorted(event.data["peer_id"] for event in deleted) == sorted([first["id"], third["id"]])
    retry = client.post(f"/ui/instances/{iid}/peers/delete",
                        data={**token, "peer_ids": [first["id"], third["id"]]})
    assert retry.status_code == 404 and "unknown peer" in retry.text
    assert client.get(f"/v1/peers/{second['id']}", headers=BEARER).status_code == 200
    client.cookies.clear()
    login(client)
    guard = client.post(f"/ui/instances/{iid}/delete",
                        data={"_csrf": csrf_of(client)["X-CSRF-Token"], "confirm": "yes"})
    assert guard.status_code == 409 and "peers or placements" in guard.text


def test_access_approval_schedules_one_notification_and_failed_recipient_does_not_block(session, crypto):
    instance = service.create_instance(session, "wg0", 12000, "10.0.0.1/24", crypto=crypto)
    instance_ids = [instance.id]
    first = service_users.create_request(session, "access", 4242, "smoke_first", "Smoke", None)
    service_users.approve_request(session, first.id, None, None, instance_ids=instance_ids)
    telegram = service_users.create_request(session, "access", 4243, "telegram_approved", "Bot", None)
    service_users.approve_request(session, telegram.id, 999, "root", instance_ids=instance_ids,
                                  notify_telegram=False)  # bot already notifies directly
    second = service_users.create_request(session, "access", 4244, "later_recipient", "Later", None)
    service_users.approve_request(session, second.id, None, None, instance_ids=instance_ids)
    session.commit()

    # Compatibility signal: a legacy caller without the header is treated as the old
    # inline-notifying bot; a new bot opts out explicitly and a new API client opts in.
    assert bot_notifications.notify_for_approval(None, 999) is False
    assert bot_notifications.notify_for_approval("0", 999) is False
    assert bot_notifications.notify_for_approval("1", 999) is True

    queued = list(session.scalars(select(TelegramNotification).order_by(TelegramNotification.id)))
    assert [(row.request_id, row.tg_id, row.status) for row in queued] == [
        (first.id, 4242, "pending"),
        (second.id, 4244, "pending"),
    ]

    failed = bot_notifications.claim(session, limit=1)[0]
    assert failed.tg_id == 4242 and failed.attempts == 1
    # A stale worker cannot acknowledge a newer lease generation.
    assert bot_notifications.acknowledge(session, failed.id, 0, ok=True)[1] is False
    bot_notifications.acknowledge(session, failed.id, failed.attempts, ok=False,
                                  error="Forbidden", permanent=True)
    session.commit()
    assert session.get(TelegramNotification, failed.id).status == "failed"

    # A permanently undeliverable applicant must not hold back the next one.
    next_row = bot_notifications.claim(session, limit=1)[0]
    assert next_row.tg_id == 4244
    bot_notifications.acknowledge(session, next_row.id, next_row.attempts, ok=True)
    session.commit()
    assert session.get(TelegramNotification, next_row.id).status == "sent"

    with pytest.raises(service_users.UserError):
        service_users.approve_request(session, first.id, None, None)
    session.commit()
    assert len(list(session.scalars(select(TelegramNotification)))) == 2


def test_ack_cas_allows_only_one_concurrent_winner(session, crypto):
    instance = service.create_instance(session, "wg0", 12300, "10.11.0.1/24", crypto=crypto)
    request = service_users.create_request(session, "access", 9301, "cas_applicant", "Cas", None)
    service_users.approve_request(session, request.id, None, None, instance_ids=[instance.id])
    session.commit()
    row = bot_notifications.claim(session, limit=1)[0]
    session.commit()
    ident, generation = row.id, row.attempts
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    barrier = threading.Barrier(2)
    results = []

    def worker():
        with factory() as s:
            barrier.wait(timeout=5)
            _, applied = bot_notifications.acknowledge(s, ident, generation, ok=True)
            s.commit()
            results.append(applied)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [False, True]
    with factory() as s:
        assert s.get(TelegramNotification, ident).status == "sent"


def test_webui_approve_route_queues_and_claim_ack_uses_lease_generation(ui, crypto):
    client, sessions = ui
    assert login(client).status_code == 200
    with sessions.begin() as s:
        instance = service.create_instance(s, "notify0", 12100, "10.9.0.1/24", crypto=crypto)
        request = service_users.create_request(s, "access", 9101, "smoke_applicant", "Smoke", None)
        iid = instance.id

    csrf = csrf_of(client)["X-CSRF-Token"]
    approved = client.post(
        f"/ui/requests/{request.id}/approve",
        data={"default_limit": "3", "instance_ids": [str(iid)]},
        headers={"X-CSRF-Token": csrf},
    )
    assert approved.status_code == 204, approved.text
    with sessions() as s:
        row = s.scalar(select(TelegramNotification).where(
            TelegramNotification.request_id == request.id))
        assert row is not None and row.status == "pending" and row.tg_id == 9101
        ident = row.id

    # The real route writes web.request_approve, so this single replay is allowed
    # and idempotent; it does not create a second row.
    replay = client.post("/v1/bot/notifications/replay",
                         json={"request_id": request.id}, headers=BEARER)
    assert replay.status_code == 200 and replay.json()["id"] == ident

    claimed = client.post("/v1/bot/notifications/claim", headers=BEARER).json()
    assert [item["id"] for item in claimed] == [ident] and claimed[0]["attempts"] == 1
    stale = client.post(f"/v1/bot/notifications/{ident}/ack",
                        json={"attempts": 0, "ok": True}, headers=BEARER)
    assert stale.status_code == 409

    # Expire the first lease and verify the next claim is a new generation.
    with sessions.begin() as s:
        s.get(TelegramNotification, ident).lease_until = datetime.now(UTC) - timedelta(seconds=1)
    taken_over = client.post("/v1/bot/notifications/claim", headers=BEARER).json()
    assert [item["id"] for item in taken_over] == [ident] and taken_over[0]["attempts"] == 2
    old_ack = client.post(f"/v1/bot/notifications/{ident}/ack",
                          json={"attempts": 1, "ok": True}, headers=BEARER)
    assert old_ack.status_code == 409
    ack = client.post(f"/v1/bot/notifications/{ident}/ack",
                      json={"attempts": 2, "ok": True}, headers=BEARER)
    assert ack.status_code == 200 and ack.json()["status"] == "sent"

    # Replay stays narrow: the applicant must still be the active Telegram user.
    with sessions.begin() as s:
        s.scalar(select(User).where(User.tg_id == 9101)).status = "disabled"
    rejected = client.post("/v1/bot/notifications/replay",
                           json={"request_id": request.id}, headers=BEARER)
    assert rejected.status_code == 409

    # Even an explicit replay must not reset a terminal row or its attempt generation.
    with sessions.begin() as s:
        s.scalar(select(User).where(User.tg_id == 9101)).status = "enabled"
        terminal = s.get(TelegramNotification, ident)
        terminal.status, terminal.attempts, terminal.last_error = "failed", 3, "Forbidden"
    replayed = client.post("/v1/bot/notifications/replay",
                           json={"request_id": request.id}, headers=BEARER)
    assert replayed.status_code == 200 and replayed.json()["status"] == "failed"
    with sessions() as s:
        terminal = s.get(TelegramNotification, ident)
        assert terminal.status == "failed" and terminal.attempts == 3


def test_old_bot_approval_does_not_queue_and_api_notifications_use_generation(ui, crypto):
    client, sessions = ui
    with sessions.begin() as s:
        instance = service.create_instance(s, "notify1", 12200, "10.10.0.1/24", crypto=crypto)
        old_bot = service_users.create_request(s, "access", 9201, "old_bot_applicant", "Old", None)
        opted_out = service_users.create_request(s, "access", 9202, "opted_out", "Out", None)
        opted_in = service_users.create_request(s, "access", 9203, "opted_in", "In", None)
        no_audit = service_users.create_request(s, "access", 9204, "no_audit", "No", None)
        iid = instance.id
        # A direct Web UI-style decision without the audit event cannot be replayed.
        service_users.approve_request(s, no_audit.id, None, None, instance_ids=[iid],
                                      notify_telegram=False)
    body = {"admin_tg_id": 777, "admin_username": "root", "default_limit": 3,
            "instance_ids": [iid]}
    # Exact old-bot request: no compatibility header, Telegram admin id present.
    assert client.post(f"/v1/requests/{old_bot.id}/approve", json=body,
                       headers=BEARER).status_code == 200
    assert client.post(f"/v1/requests/{opted_out.id}/approve", json=body,
                       headers={**BEARER, "X-WGOCTOPUS-NOTIFY": "0"}).status_code == 200
    assert client.post(f"/v1/requests/{opted_in.id}/approve", json=body,
                       headers={**BEARER, "X-WGOCTOPUS-NOTIFY": "1"}).status_code == 200
    with sessions() as s:
        queued = list(s.scalars(select(TelegramNotification)))
        assert [(row.request_id, row.status) for row in queued] == [(opted_in.id, "pending")]
    claimed = client.post("/v1/bot/notifications/claim", headers=BEARER).json()
    assert [row["id"] for row in claimed] == [queued[0].id] and claimed[0]["tg_id"] == 9203
    assert client.post(f"/v1/bot/notifications/{claimed[0]['id']}/ack",
                       json={"attempts": 0, "ok": True}, headers=BEARER).status_code == 409
    ack = client.post(f"/v1/bot/notifications/{claimed[0]['id']}/ack",
                      json={"attempts": claimed[0]["attempts"], "ok": True}, headers=BEARER)
    assert ack.status_code == 200 and ack.json()["status"] == "sent"
    # Old bot approvals and service decisions without Web UI audit evidence are rejected.
    for request_id in (old_bot.id, no_audit.id):
        replay = client.post("/v1/bot/notifications/replay",
                             json={"request_id": request_id}, headers=BEARER)
        assert replay.status_code == 409



def test_event_retention_prunes_keeps_totals_and_never_reuses_ids(session):
    now = datetime.now(UTC)
    cursor_event = Event(id=5000, ts=now - timedelta(days=10), kind="failover.executed",
                         subject="1", data={})
    session.add_all([
        cursor_event,
        Event(ts=now - timedelta(days=9), kind="instance.switched", subject="1", data={}),
        AlertState(key="last_event_id", value="5000"),
    ])
    session.commit()
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)

    assert events_retention.prune_events(factory, 7, should_stop=lambda: True) == 0
    with factory() as stopped:
        assert stopped.get(Event, 5000) is not None
    assert events_retention.prune_events(factory, 7) == 2
    session.expire_all()
    assert session.get(Event, 5000) is None
    assert session.get(EventSummary, "failover.executed").pruned_count == 1
    assert session.get(EventSummary, "instance.switched").pruned_count == 1
    metrics = render_metrics(session, settings=Settings())
    assert 'wgoctopus_events_total{kind="failover.executed"} 1' in metrics
    assert 'wgoctopus_events_total{kind="instance.switched"} 1' in metrics
    assert 'wgoctopus_failover_last_event_timestamp_seconds{kind="failover.executed"}' in metrics

    fresh = Event(ts=now, kind="failover.executed", subject="1", data={})
    session.add(fresh)
    session.commit()
    assert fresh.id > 5000  # AUTOINCREMENT: the alert cursor cannot skip this event
    assert 'wgoctopus_events_total{kind="failover.executed"} 2' in render_metrics(session, settings=Settings())


def test_events_page_is_admin_only_keyset_paginated_and_hides_payloads(ui):
    client, sessions = ui
    login(client)
    timestamp = datetime.now(UTC)
    with sessions.begin() as s:
        for _ in range(101):
            s.add(Event(ts=timestamp, kind="node.recovered", subject="1",
                        data={"secret": "do-not-render"}))
    page = client.get("/ui/events")
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    assert "do-not-render" not in page.text
    assert "Whole retention" in page.text and "7 day(s)" in page.text
    assert page.text.count("<code>node.recovered</code>") == 100
    assert "Newest" not in page.text
    match = re.search(r'href="(/ui/events\?[^"]*cursor[^"]*)"', page.text)
    assert match
    second = client.get(html.unescape(match.group(1)))
    assert second.status_code == 200
    assert second.text.count("<code>node.recovered</code>") == 1
    assert "Newest" in second.text

    def malformed_cursor(payload):
        raw = json.dumps(payload) if not isinstance(payload, str) else payload
        return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")

    assert client.get("/ui/events", params={"cursor": "x" * 200}).status_code == 200
    assert client.get("/ui/events", params={"cursor": malformed_cursor(
        [timestamp.isoformat(), 2**63])}).status_code == 200
    assert client.get("/ui/events", params={"cursor": malformed_cursor(
        ["9999-12-31T23:59:59.999999-12:00", 1])}).status_code == 200
    settings_page = client.get("/ui/settings")
    assert settings_page.status_code == 200
    assert 'href="/ui/bootstrap"' in settings_page.text and 'href="/ui/events"' in settings_page.text
    assert "events_retention_days" not in settings_page.text
    retention_page = client.get("/ui/settings?section=retention")
    assert retention_page.status_code == 200 and "events_retention_days" in retention_page.text
    assert client.get("/ui/profile").status_code == 200
    with sessions.begin() as s:
        s.execute(delete(Event))
    empty = client.get("/ui/events")
    assert empty.status_code == 200 and 'colspan="4"' in empty.text
    assert "No events are retained" in empty.text
    login(client, "ops")
    operator_settings = client.get("/ui/settings")
    assert operator_settings.status_code == 200 and 'href="/ui/bootstrap"' in operator_settings.text
    assert 'href="/ui/api-tokens"' not in operator_settings.text
    assert "events_retention_days" not in operator_settings.text
    assert client.get("/ui/profile").status_code == 200
    assert client.get("/ui/events").status_code == 403


def test_dashboard_readiness_matches_readyz_and_lists_actionable_items(ui, crypto):
    client, sessions = ui
    assert login(client).status_code == 200
    instance, node_a, node_b = make_instance(client, "dash0", index=5)
    now = datetime.now(UTC)
    with sessions.begin() as s:
        proposals = [FailoverProposal(instance_id=instance["id"], hop_id=node_a["id"],
                                      from_node_id=node_a["id"], to_node_id=node_b["id"],
                                      state="pending", mode_at_creation="auto", reason="health",
                                      expires_at=now + timedelta(minutes=5 + offset))
                     for offset in range(4)]
        expired = FailoverProposal(instance_id=instance["id"], hop_id=node_a["id"],
                                   from_node_id=node_a["id"], to_node_id=node_b["id"],
                                   state="pending", mode_at_creation="auto", reason="health",
                                   expires_at=now - timedelta(minutes=5))
        s.add_all([*proposals, expired])
        s.flush()
        access = service_users.create_request(s, "access", 5501, "dash_access", "Dash", None)
        s.add(UserRequest(type="limit", status="pending", tg_id=5502, username="dash_limit",
                          requested_limit=7, previous_limit=3))
        s.flush()
        s.add(Event(ts=now, kind="node.in_sync", subject=str(node_a["id"]), data={}))

    page = client.get("/ui/")
    assert page.status_code == 200
    # Minimal strip: /readyz answer plus the latest known successful sync, no
    # reconciliation summary duplicating the inventory below.
    assert "/readyz" in page.text and "Last successful sync" in page.text
    assert "Node reconciliation" not in page.text and "Orchestrator readiness" not in page.text
    # One row per actionable item, expired pending proposals are not attention.
    assert page.text.count('href="/ui/failover#proposal-') == 3
    assert f"/ui/failover#proposal-{expired.id}" not in page.text
    # Specific review links: failover row anchor and request deep link.
    assert f"request_id={access.id}" in page.text and f"#request-{access.id}" in page.text
    assert "dash_access requested access" in page.text
    assert "dash_limit requested a device limit of 7 (previous 3)" in page.text
    assert "View all 4 pending failover proposals" in page.text
    assert "View all 2 pending requests" not in page.text  # exactly the two rows shown

    client.app.state.readiness_probe = lambda: False
    try:
        assert client.get("/readyz").status_code == 503
        assert "Not ready" in client.get("/ui/").text
    finally:
        del client.app.state.readiness_probe
    assert client.get("/readyz").status_code == 200

    # Polling region carries the same bounded queue.
    fragment = client.get("/ui/fragments/status")
    assert fragment.status_code == 200
    assert fragment.text.count('href="/ui/failover#proposal-') == 3


def test_dashboard_queue_is_role_scoped(ui, crypto):
    client, sessions = ui
    assert login(client).status_code == 200
    instance, node_a, node_b = make_instance(client, "role0", index=6)
    now = datetime.now(UTC)
    with sessions.begin() as s:
        proposal = FailoverProposal(instance_id=instance["id"], hop_id=node_a["id"],
                                    from_node_id=node_a["id"], to_node_id=node_b["id"],
                                    state="pending", mode_at_creation="auto", reason="health",
                                    expires_at=now + timedelta(minutes=5))
        s.add(proposal)
        s.add(UserRequest(type="access", status="pending", tg_id=5601,
                          username="private_applicant", first_name="Private"))
        s.flush()
        proposal_id = proposal.id
    webauth_password = PW

    for username, role in (("ops", "operator"), ("view1", "viewer"), ("usr1", "user")):
        if role != "operator":
            with sessions.begin() as s:
                webauth.create_account(s, username, webauth_password, role)
        client.cookies.clear()
        assert login(client, username).status_code == 200
        page = client.get("/ui/")
        assert page.status_code == 200
        # Every role sees the same minimal /readyz strip.
        assert "/readyz" in page.text
        if role == "viewer" or role == "user":
            # They cannot decide, so nothing actionable is queued for them.
            assert f"#proposal-{proposal_id}" not in page.text
            assert "Review failover" not in page.text
            assert "private_applicant" not in page.text and "request_id=" not in page.text
            assert "Nothing needs attention." in page.text
            fragment = client.get("/ui/fragments/status")
            assert fragment.status_code == 200 and "private_applicant" not in fragment.text
        if role == "operator":
            assert f"/ui/failover#proposal-{proposal_id}" in page.text
            assert "Review failover" in page.text
            assert "private_applicant" not in page.text and "request_id=" not in page.text

def test_node_identity_admin_session_and_actor(ui):
    import asyncssh
    from wgoctopus_orch import node_identity

    client, sessions = ui
    node_id = add_node(client)['id']
    url = f'/v1/nodes/{node_id}/identity'
    assert client.get(url).status_code == 401
    assert login(client, 'ops').status_code == 200
    assert client.get(url).status_code == 403
    assert login(client).status_code == 200
    assert client.get(url).status_code == 200
    assert client.post(url + '/probe').status_code == 403
    assert client.post(url + '/confirm', json={}).status_code == 403
    key = asyncssh.generate_private_key('ssh-ed25519')
    with sessions.begin() as s:
        node_identity.record_observation(s, node_id, '127.0.0.1', 22, key.export_public_key(), 0)
    csrf = client.get('/auth/me').json()['csrf_token']
    body = {'revision': 1, 'fingerprint': key.get_fingerprint()}
    assert client.post(url + '/confirm', json=body, headers={'X-CSRF-Token': csrf}).status_code == 200
    assert client.post(url + '/confirm', json=body, headers={'X-CSRF-Token': csrf}).status_code == 409
    with sessions() as s:
        event = s.query(Event).filter_by(kind='node.identity.confirmed', subject=str(node_id)).one()
        assert event.data['actor'] == 'admin'
    assert client.get(url, headers=BEARER).status_code == 200
