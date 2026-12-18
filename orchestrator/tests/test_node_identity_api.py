from unittest.mock import AsyncMock

import asyncssh
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_smoke import BEARER, PW, build, login

from wgoctopus_orch import node_identity, service, webauth
from wgoctopus_orch.models import Event, NodeIdentity, WebAccount, WebSession


@pytest.fixture
def setup(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        for role in ("admin", "viewer", "user"):
            webauth.create_account(s, role, PW, role)
        node = service.create_node(s, "node", "192.0.2.1", "root", crypto=crypto)
        node_id = node.id
    with TestClient(app) as client:
        yield client, sessions, node_id
    engine.dispose()


def test_probe_confirm_and_failures(setup, monkeypatch):
    client, sessions, ident = setup
    url = f"/v1/nodes/{ident}/identity"
    assert client.get(url, headers=BEARER).json()["revision"] == 0
    with sessions() as s:
        assert s.get(NodeIdentity, ident) is None
    key = asyncssh.generate_private_key("ssh-ed25519")
    monkeypatch.setattr(node_identity.asyncssh, "get_server_host_key", AsyncMock(return_value=key))
    view = client.post(url + "/probe", headers=BEARER).json()
    body = {"revision": view["revision"], "candidate_fingerprint": view["candidate"]["fingerprint"]}
    assert client.post(url + "/confirm", headers=BEARER, json={**body, "candidate_fingerprint": "wrong"}).status_code == 409
    assert client.post(url + "/confirm", headers=BEARER, json={**body, "revision": str(body["revision"])}).status_code == 422
    assert client.post(url + "/confirm", headers=BEARER, json=body).json()["trusted"]
    assert client.post(url + "/confirm", headers=BEARER, json=body).status_code == 409
    with sessions() as s:
        assert len(s.scalars(select(Event).where(Event.kind == "node.identity.confirmed")).all()) == 1
    monkeypatch.setattr(node_identity.asyncssh, "get_server_host_key", AsyncMock(side_effect=OSError("secret")))
    response = client.post(url + "/probe", headers=BEARER)
    assert response.status_code == 422 and "secret" not in response.text
    assert client.get(url, headers=BEARER).json()["candidate"]["fingerprint"] is None
    for suffix, method in (("", client.get), ("/probe", client.post), ("/confirm", client.post)):
        kwargs = {"json": body} if suffix == "/confirm" else {}
        assert method("/v1/nodes/999999/identity" + suffix, headers=BEARER, **kwargs).status_code == 404


@pytest.mark.parametrize("role", ["admin", "viewer", "user"])
def test_session_authorization(setup, monkeypatch, role):
    client, sessions, ident = setup
    url = f"/v1/nodes/{ident}/identity"
    assert login(client, role).status_code == 200
    with sessions() as s:
        csrf = s.scalar(select(WebSession.csrf_token))
    monkeypatch.setattr(node_identity.asyncssh, "get_server_host_key", AsyncMock(return_value=asyncssh.generate_private_key("ssh-ed25519")))
    if role == "admin":
        assert client.get(url).status_code == 200
        assert client.post(url + "/probe").status_code == 403
        assert client.post(url + "/probe", headers={"X-CSRF-Token": "wrong"}).status_code == 403
        view = client.post(url + "/probe", headers={"X-CSRF-Token": csrf}).json()
        body = {"revision": view["revision"], "candidate_fingerprint": view["candidate"]["fingerprint"]}
        assert client.post(url + "/confirm", json=body).status_code == 403
        assert client.post(url + "/confirm", headers={"X-CSRF-Token": "wrong"}, json=body).status_code == 403
        assert client.post(url + "/confirm", headers={"X-CSRF-Token": csrf}, json=body).json()["trusted"]
        with sessions.begin() as s:
            s.scalar(select(WebAccount).where(WebAccount.username == role)).enabled = False
        assert client.get(url).status_code in (401, 403)
    else:
        assert client.get(url).status_code == 403
        assert client.post(url + "/probe", headers={"X-CSRF-Token": csrf}).status_code == 403
        assert client.post(url + "/confirm", headers={"X-CSRF-Token": csrf}, json={"revision": 0, "candidate_fingerprint": "x"}).status_code == 403


@pytest.mark.parametrize("field,value,original", [("ssh_host", "192.0.2.2", "192.0.2.1"), ("ssh_port", 2222, 22)])
def test_patch_invalidation_and_aba(setup, monkeypatch, field, value, original):
    client, _, ident = setup
    url = f"/v1/nodes/{ident}"
    identity = url + "/identity"
    monkeypatch.setattr(node_identity.asyncssh, "get_server_host_key", AsyncMock(return_value=asyncssh.generate_private_key("ssh-ed25519")))
    observed = client.post(identity + "/probe", headers=BEARER).json()
    assert client.patch(url, headers=BEARER, json={field: original}).status_code == 200
    assert client.get(identity, headers=BEARER).json()["revision"] == observed["revision"]
    for address in (value, original):
        assert client.patch(url, headers=BEARER, json={field: address}).status_code == 200
    view = client.get(identity, headers=BEARER).json()
    assert view["revision"] == observed["revision"] + 2
    assert view["candidate"]["fingerprint"] is None
    assert client.post(identity + "/confirm", headers=BEARER, json={"revision": observed["revision"], "candidate_fingerprint": observed["candidate"]["fingerprint"]}).status_code == 409


def test_ip_validation(setup):
    client, _, ident = setup
    url = f"/v1/nodes/{ident}"
    assert client.patch(url, headers=BEARER, json={"ssh_host": "example.com"}).status_code == 422
    assert client.post("/v1/nodes", headers=BEARER, json={"name": "bad", "ssh_host": "example.com", "ssh_user": "root"}).status_code == 422
    response = client.patch(url, headers=BEARER, json={"ssh_host": "2001:0db8::1"})
    assert response.status_code == 200
    assert response.json()["ssh_host"] == "2001:db8::1"
