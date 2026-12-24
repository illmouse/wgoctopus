from html.parser import HTMLParser

import pytest
from sqlalchemy import select
from test_smoke import BEARER, TOKEN, csrf_of, login, make_instance
from test_smoke import ui as ui_fixture

from wgoctopus_orch.models import Node, Placement

ui = ui_fixture


class Buttons(HTMLParser):
    def __init__(self):
        super().__init__()
        self.buttons = []

    def handle_starttag(self, tag, attrs):
        if tag == 'button':
            self.buttons.append(dict(attrs))


@pytest.mark.parametrize('bind,expected,source', [
    ('192.0.2.77', '192.0.2.77', 'Placement bind IP'),
    (None, '192.0.2.22', 'Backend IP override'),
])
def test_switch_preview_uses_target_placement(ui, bind, expected, source):
    client, sessions = ui
    instance, active, standby = make_instance(client)
    iid, aid, sid = instance['id'], active['id'], standby['id']
    with sessions.begin() as s:
        s.get(Node, aid).backend_ip = '192.0.2.11'
        s.get(Node, sid).backend_ip = '192.0.2.22'
        p = s.scalar(select(Placement).where(Placement.instance_id == iid, Placement.node_id == sid))
        p.bind_ip = bind
        p.bind_ack_required = bool(bind)
    response = client.post('/v1/nodes', headers=BEARER, json={
        'name': 'preview-hop', 'kind': 'hop', 'ssh_host': '198.51.100.4',
        'ssh_user': 'root', 'agent_token': TOKEN, 'hop_ip': '198.51.100.4', 'wan_interface': 'eth0',
    })
    assert response.status_code == 201
    login(client)
    assert client.post('/ui/failover/links', data={'hop_id': response.json()['id'], 'instance_id': iid}, headers=csrf_of(client)).status_code == 303
    page = client.get(f'/ui/instances/{iid}').text
    buttons = Buttons()
    buttons.feed(page)
    switch = next(b for b in buttons.buttons if b.get('hx-post') == f'/ui/instances/{iid}/switch?node_id={sid}')
    assert expected in switch['hx-confirm'] and source in switch['hx-confirm']
    assert 'may be pending' in switch['hx-confirm']
    assert f'<code>{expected}</code> {source}' in page
    assert '<code>192.0.2.11</code> Backend IP override' in page
    if bind:
        assert '192.0.2.22' not in switch['hx-confirm']
    assert 'applied state is not verified here' in page
    assert client.post(f'/ui/instances/{iid}/switch?node_id={sid}').status_code == 403
    manual = client.get('/ui/failover').text.split('action="/ui/failover/manual"', 1)[1].split('</form>', 1)[0]
    assert 'name="_csrf"' in manual and 'name="confirm" value="yes"' in manual
    assert '192.0.2.22' not in manual
    assert client.post('/ui/failover/manual', data={'instance_id': iid, 'node_id': sid, 'confirm': 'yes'}).status_code == 403
