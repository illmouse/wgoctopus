import asyncssh
import pytest
from fastapi.testclient import TestClient
from test_smoke import PW, build, login

from wgoctopus_orch import service, webauth
from wgoctopus_orch.models import NodeIdentity


@pytest.mark.parametrize("role", ["admin", "viewer"])
def test_trust_status_real_pages(tmp_path, crypto, monkeypatch, role):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    private_key = asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
    with sessions.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
        if role != "admin":
            webauth.create_account(s, "viewer", PW, "viewer")
        node = service.create_node(s, "testnode", "192.0.2.1", "root", crypto=crypto,
                                   ssh_private_key=private_key, agent_token="token-secret-sentinel")
        ident = node.id
    with TestClient(app, follow_redirects=False) as client:
        assert login(client, role).status_code == 200
        page = client.get(f"/ui/nodes/{ident}")
        assert page.status_code == 200
        assert "no approved key is stored" in page.text
        assert "blocked before SSH" in page.text
        assert "192.0.2.1:22" in page.text
        assert "differs from the approved key" not in page.text
        assert private_key not in page.text
        assert "token-secret-sentinel" not in page.text
        assert "test-admin-token" not in page.text
        assert "apply-dangerous" not in page.text
        listing = client.get("/ui/nodes")
        assert listing.status_code == 200
        assert "SSH trust required" in listing.text
        key1 = asyncssh.generate_private_key("ssh-ed25519")
        key2 = asyncssh.generate_private_key("ssh-ed25519")
        with sessions.begin() as s:
            s.add(NodeIdentity(node_id=ident, trusted_host="192.0.2.1", trusted_port=22,
                               trusted_key=key1.export_public_key().decode(),
                               observed_host="192.0.2.1", observed_port=22,
                               observed_key=key2.export_public_key().decode(), revision=1))
        page = client.get(f"/ui/nodes/{ident}?diff=1")
        assert "differs from the approved key" in page.text
        assert (key1.get_fingerprint() in page.text) is (role == "admin")
        assert (key2.get_fingerprint() in page.text) is (role == "admin")
        assert "Historical revision difference" in page.text
        assert "apply-dangerous" not in page.text
        with sessions.begin() as s:
            identity = s.get(NodeIdentity, ident)
            identity.observed_key = identity.trusted_key
        page = client.get(f"/ui/nodes/{ident}")
        assert page.status_code == 200
        assert "SSH trust required" not in page.text
    engine.dispose()
