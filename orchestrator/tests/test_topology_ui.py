import hashlib
import html
import json
import re
import xml.etree.ElementTree as ET

import pytest
from fastapi.testclient import TestClient
from test_smoke import BEARER, PW, build, login

from wgoctopus_orch import service, webauth
from wgoctopus_orch.models import Instance
from wgoctopus_orch.webui import SECURITY_HEADERS, nav_items


@pytest.fixture
def topology_ui(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        for role in ("admin", "operator", "viewer", "user"):
            webauth.create_account(s, role, PW, role)
        a = service.create_instance(s, "wg0", 12000, "10.0.0.1/24", crypto=crypto)
        b = service.create_instance(s, "wg1", 12001, "10.0.1.1/24", crypto=crypto)
        n = service.create_node(s, "safe", "192.0.2.10", "secret-user", crypto=crypto)
        h = service.create_node(
            s,
            "hop",
            "192.0.2.1",
            "root",
            kind="hop",
            hop_ip="192.0.2.1",
            wan_interface="eth0",
            crypto=crypto,
        )
        service.place(s, a.id, n.id, crypto=crypto)
        service.place(s, b.id, n.id, crypto=crypto)
        service.create_hop_link(s, h.id, a.id, crypto=crypto)
        a.endpoint_host = h.hop_ip
        b.endpoint_host = "unresolved.example.test"
        a.name = "<img src=x onerror=alert(1)>"
        n.name = "<script>alert(2)</script>"
    with TestClient(app, follow_redirects=False) as client:
        yield client, sessions
    engine.dispose()


def headers(response):
    for key, value in SECURITY_HEADERS.items():
        assert response.headers[key] == value


def test_topology_unauthenticated_and_bearer_denied(topology_ui):
    client, _ = topology_ui
    for auth in ({}, BEARER):
        page = client.get("/ui/topology", headers=auth)
        assert page.status_code == 303 and page.headers["location"] == "/login"
        snapshot = client.get("/ui/topology/snapshot", headers=auth)
        assert snapshot.status_code == 401
        headers(page)
        headers(snapshot)


@pytest.mark.parametrize("role", ["viewer", "operator", "admin"])
def test_topology_model_snapshot_and_safe_rendering(topology_ui, role):
    client, _ = topology_ui
    assert login(client, role).status_code == 200
    page = client.get("/ui/")
    assert page.status_code == 200
    headers(page)
    assert "<script>alert(2)</script>" not in page.text
    assert "<img src=x onerror=alert(1)>" not in page.text
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in page.text
    assert 'href="/ui/topology"' not in page.text
    assert 'aria-current="page"' in page.text
    assert 'id="topology-layout"' in page.text
    assert '<option value="readable">Readable flow</option>' in page.text
    assert '<option value="elk">ELK layered</option>' in page.text
    assert "data-topology-inspector" not in page.text
    assert "data-topology-details" not in page.text
    assert "data-topology-nodes" not in page.text
    redirect = client.get("/ui/topology")
    assert redirect.status_code == 303 and redirect.headers["location"] == "/ui/#topology"
    assert "data-topology" not in client.get("/ui/fragments/status").text
    assert not any(url == "/ui/topology" for url, _ in nav_items(role))
    embedded = json.loads(html.unescape(re.search(r'data-snapshot="([^"]+)"', page.text)[1]))
    response = client.get("/ui/topology/snapshot")
    assert response.status_code == 200
    headers(response)
    snapshot = response.json()
    assert embedded["elements"] == snapshot["elements"]
    assert len(snapshot["instances"]) == 2
    assert snapshot["instances"][1]["endpoint_resolution"] == "unknown"
    assert snapshot["instances"][0]["ingress_routes"][0]["probe"]["state"] == "unknown"
    assert len([e for e in snapshot["elements"] if e["data"]["kind"] == "physical"]) == 2
    assert all(
        e["data"]["forwarding"] is False
        for e in snapshot["elements"]
        if e["data"]["kind"] == "placement"
    )
    assert "secret-user" not in response.text and "192.0.2.10" not in response.text
    assert "192.0.2.1" in response.text
    assert snapshot["schema_version"] == 2
    assert "private_key" not in response.text and "agent_token" not in response.text
    assert client.get("/v1/instances").status_code == 401


def test_topology_user_denied_and_navigation_hidden(topology_ui):
    client, _ = topology_ui
    assert login(client, "user").status_code == 200
    for path in ("/ui/topology", "/ui/topology/snapshot"):
        response = client.get(path)
        assert response.status_code == 403
        headers(response)
    dashboard = client.get("/ui/")
    assert dashboard.status_code == 200
    assert "data-topology" not in dashboard.text
    assert "data-snapshot" not in dashboard.text
    assert "/static/topology" not in dashboard.text
    assert "secret-user" not in dashboard.text
    assert not any(url == "/ui/topology" for url, _ in nav_items("user"))
    assert not any(url == "/ui/topology" for url, _ in nav_items("invalid"))


def test_topology_refresh_removal_and_empty(topology_ui):
    client, sessions = topology_ui
    login(client, "viewer")
    with sessions.begin() as s:
        for instance in s.query(Instance):
            s.delete(instance)
    snapshot = client.get("/ui/topology/snapshot").json()
    assert snapshot["instances"] == [] and snapshot["elements"] == []
    page = client.get("/ui/")
    assert page.status_code == 200
    assert "No instances configured." in page.text
    assert '<script src="/static/topology.js" defer>' in page.text


def test_topology_assets_and_packaging(topology_ui):
    client, _ = topology_ui
    for path in (
        "topology.css",
        "topology.js",
        "vendor/cytoscape/cytoscape-3.34.2.min.js",
        "vendor/cytoscape/LICENSE",
        "vendor/cytoscape/cytoscape-elk-2.3.0.js",
        "vendor/cytoscape/elk-0.9.3.bundled.js",
        "vendor/cytoscape/ELK-LICENSE.md",
        "vendor/cytoscape/CYTOSCAPE-ELK-LICENSE",
    ):
        assert client.get("/static/" + path).status_code == 200


def test_topology_original_circle_assets(topology_ui):
    client, _ = topology_ui
    # Approved option B source hashes pin geometry and palette, not a redraw.
    approved = {
        "topology-icon-clients.svg": "baacd6a1d9ae3cf95d57682b1890d25aa1c0edd799f8d73ab7cac037bf279f98",
        "topology-icon-clients-dark.svg": "12e346c2f65f18376290fd5bff22690be439fade6cde33e6e5b9b7cf03f780f8",
        "topology-icon-hop.svg": "c9edccb7e5df0b0fe85edc6e59d6271cf898e9b8d6933bd3566508dac32059e0",
        "topology-icon-hop-dark.svg": "a70809cb7ad727d9900ac8ca98e40e7818d023a9e91d90d35ccb9a4fecb6d17d",
        "topology-icon-awg.svg": "48a8cf5f11fa98054291391674140e97f747330c1877aa7d0ff21f034cc5e937",
        "topology-icon-awg-dark.svg": "bd6177b493b3f951c56d00b79c45491d6ec00b81526a0aa570a6ccf9cc5355ba",
        "topology-icon-internet.svg": "96542d440d3d6d99c3da0ddfcc60f0a38bbabf7543112bd5325cf469cf0c2b6f",
        "topology-icon-internet-dark.svg": "c152167a6e312ac706aabee1be5a8b2aba21b7283726528be9eb0a2f37e69293",
    }
    for name, digest in approved.items():
        response = client.get(f"/static/{name}")
        assert response.status_code == 200
        assert hashlib.sha256(response.content).hexdigest() == digest
        svg = ET.fromstring(response.content)
        assert svg.attrib["viewBox"] == "0 0 100 100"
        assert svg.find(".//{http://www.w3.org/2000/svg}circle").attrib["r"] == "48.5"
        assert not any(
            token in response.text for token in ("<image", "href=", "<script", "<foreignObject")
        )
        assert "http" not in response.text.replace("http://www.w3.org/2000/svg", "")
    provenance = client.get("/static/TOPOLOGY-ICONS.md")
    assert provenance.status_code == 200
    assert "not the official AmneziaWG mark" in provenance.text
