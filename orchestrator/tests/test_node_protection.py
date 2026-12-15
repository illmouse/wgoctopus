from html.parser import HTMLParser
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_smoke import PW, build, login

from wgoctopus_orch import service, webauth
from wgoctopus_orch.models import Event, Node, WebSession


class ProtectionForm(HTMLParser):
    def __init__(self, action):
        super().__init__()
        self.action = action
        self.inside = False
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("action") == self.action:
            assert attrs.get("method") == "post"
            self.inside = True
        elif self.inside and tag == "input" and attrs.get("type") == "hidden":
            self.fields[attrs["name"]] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False


def snapshot(sessions, node_id):
    with sessions() as s:
        events = s.scalars(select(Event.id).where(Event.kind == "web.node_protection")).all()
        return s.get(Node, node_id).protected, list(events)


@pytest.mark.parametrize("role", ["admin", "viewer", "user"])
def test_protection_permissions_and_persistence(tmp_path, crypto, monkeypatch, role):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, "bootstrap-admin", PW, "admin")
        webauth.create_account(s, "account", PW, role)
        node = service.create_node(s, "node", "192.0.2.1", "root", crypto=crypto)
        node_id = node.id
    with TestClient(app, follow_redirects=False) as client:
        assert login(client, "account").status_code == 200
        with sessions() as s:
            token = s.scalar(select(WebSession.csrf_token))
        assert token
        create_job = Mock()
        background = Mock()
        monkeypatch.setattr(app.state.provision, "create_job", create_job)
        monkeypatch.setattr(app.state.provision, "run_in_background", background)
        url = f"/ui/nodes/{node_id}/protection"
        page = client.get(f"/ui/nodes/{node_id}")
        baseline = snapshot(sessions, node_id)
        if role == "admin":
            assert url in page.text
            for data, status in [
                ({"protected": "true"}, 403),
                ({"protected": "true", "_csrf": "bad"}, 403),
                ({"protected": "yes", "_csrf": token}, 422),
                ({"_csrf": token}, 422),
            ]:
                assert client.post(url, data=data).status_code == status
                assert snapshot(sessions, node_id) == baseline
            assert client.post(f"/ui/nodes/{node_id + 10000}/protection",
                               data={"protected": "true", "_csrf": token}).status_code == 404
            assert snapshot(sessions, node_id) == baseline
            for value, expected, count in [("true", True, 1), ("false", False, 2)]:
                form = ProtectionForm(url)
                form.feed(client.get(f"/ui/nodes/{node_id}").text)
                assert form.fields == {"_csrf": token, "protected": value}
                response = client.post(url, data=form.fields)
                assert response.status_code == 303
                state = snapshot(sessions, node_id)
                assert state[0] is expected
                assert len(state[1]) == count
                assert client.post(url, data=form.fields).status_code == 303
                assert snapshot(sessions, node_id) == state
        else:
            assert url not in page.text
            assert client.post(url, data={"_csrf": token, "protected": "true"}).status_code == 403
            assert snapshot(sessions, node_id) == baseline
        create_job.assert_not_called()
        background.assert_not_called()
        assert app.state.reconciler.kicks == []
        assert app.state.reconciler.dangerous == []
    engine.dispose()
