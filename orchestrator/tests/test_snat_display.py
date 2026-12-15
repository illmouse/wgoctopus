from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient
from test_smoke import PW, build, login

from wgoctopus_orch import service, webauth
from wgoctopus_orch.models import NodeAddress


class SnatPage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_select = False
        self.options = []
        self.forms = []
        self.warning = False
        self.text = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self.forms.append(attrs.get('action', ''))
        if tag == 'select' and attrs.get('name') == 'snat_ip':
            self.in_select = True
        if tag == 'option' and self.in_select:
            self.options.append((attrs.get('value'), 'selected' in attrs))
        if attrs.get('id') == 'snat-warning':
            self.warning = True

    def handle_endtag(self, tag):
        if tag == 'select':
            self.in_select = False

    def handle_data(self, data):
        self.text.append(data)


@pytest.mark.parametrize(('current', 'addresses', 'warning'), [
    ('192.0.2.9', [], True),
    ('192.0.2.9', ['192.0.2.10'], True),
    ('192.0.2.9', ['192.0.2.9'], False),
    (None, ['192.0.2.10'], False),
    (None, [], False),
])
def test_snat_selection(tmp_path, crypto, monkeypatch, current, addresses, warning):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, 'admin', PW, 'admin')
        webauth.create_account(s, 'viewer', PW, 'viewer')
        node = service.create_node(s, 'node', '192.0.2.1', 'root', crypto=crypto)
        node.snat_ip = current
        node_id = node.id
        for address in addresses:
            s.add(NodeAddress(node_id=node_id, address=address))
    with TestClient(app, follow_redirects=False) as client:
        assert login(client, 'admin').status_code == 200
        response = client.get(f'/ui/nodes/{node_id}')
        assert response.status_code == 200
        page = SnatPage()
        page.feed(response.text)
        assert [value for value, selected in page.options if selected] == [current or '']
        if current:
            assert sum(value == current for value, _ in page.options) == 1
        assert page.warning is warning
        if warning:
            text = ' '.join(page.text)
            assert 'does not mean it is missing from the host' in text
            assert 'Check addresses' in text and 'No changes are made automatically' in text
        assert login(client, 'viewer').status_code == 200
        viewer = SnatPage()
        viewer.feed(client.get(f'/ui/nodes/{node_id}').text)
        assert f'/ui/nodes/{node_id}/snat' not in viewer.forms
        assert not viewer.options
        assert viewer.warning is warning
    engine.dispose()
