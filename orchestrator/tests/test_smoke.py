"""Fast component smoke checks for the orchestrator.

These are the only orchestrator tests kept for CI: fresh migrations/startup
readiness/auth, one fake-agent convergence, and the operator bulk peer-delete
UI path (including the instance deletion guard).
"""

import asyncio

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import service, webauth
from wgoctopus_orch.api import create_app
from wgoctopus_orch.config import Settings
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import Event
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


def test_fresh_db_startup_readiness_and_auth(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
    with TestClient(app, follow_redirects=False) as client:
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
    assert 'data-select-all="#peer-rows"' in page.text and "Delete selected" in page.text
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
