import re

import pytest
from sqlalchemy import select
from test_smoke import login
from test_smoke import ui as ui_fixture

from wgoctopus_orch import service, webauth
from wgoctopus_orch.keys import generate_keypair
from wgoctopus_orch.models import Event, Instance, Peer, Placement

ui = ui_fixture


@pytest.fixture
def config():
    private, _ = generate_keypair()
    _, public = generate_keypair()
    psk, _ = generate_keypair()
    text = f"[Interface]\nPrivateKey = {private}\nAddress = 10.77.0.1/24\nListenPort = 51988\nMTU = 1400\nDNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 80\nS1 = 10\nS2 = 20\nS3 = 30\nS4 = 40\nH1 = 10\nH2 = 20\nH3 = 30\nH4 = 40\n[Peer]\nPublicKey = {public}\nPresharedKey = {psk}\nAllowedIPs = 10.77.0.2/32\n"
    return text, private, public, psk


def csrf(client):
    page = client.get('/ui/instances/new')
    assert page.status_code == 200
    form = page.text.split('action="/ui/instances/import"', 1)[1]
    return re.search(r'name="_csrf" value="([^"]+)', form).group(1)


def upload(client, text, token, name='imported'):
    return client.post('/ui/instances/import', data={'_csrf': token, 'name': name},
                       files={'file': ('server.conf', text, 'text/plain')})


def snapshot(sessions):
    with sessions() as session:
        return {model.__name__: [tuple(row) for row in session.execute(select(model.__table__)).all()]
                for model in (Instance, Peer, Event)}


def test_success_browser_form(ui, crypto, config):
    client, sessions = ui
    text, private, public, psk = config
    login(client)
    response = upload(client, text, csrf(client))
    assert response.status_code == 201, response.text
    assert 'PEER_NO_PRIVATE_KEY' in response.text
    with sessions() as session:
        instance = session.scalar(select(Instance).where(Instance.name == 'imported'))
        peer = session.scalar(select(Peer).where(Peer.instance_id == instance.id))
        assert crypto.decrypt(instance.private_key_enc) == private
        assert peer.public_key == public
        assert crypto.decrypt(peer.preshared_key_enc) == psk
        assert not peer.private_key_enc
        assert instance.listen_port == 51988 and instance.mtu == 1400
        assert not session.scalars(select(Placement)).all()


@pytest.mark.parametrize(('comment', 'expected_name'), [
    ('# Name', 'peer-1'),
    ('# Name =', 'peer-1'),
    ('# Name = Alice', 'Alice'),
])
def test_peer_name_comments_browser_form(ui, config, comment, expected_name):
    client, sessions = ui
    login(client)
    text = config[0].replace('[Peer]\n', f'[Peer]\n{comment}\n')
    response = upload(client, text, csrf(client))
    assert response.status_code == 201, response.text
    with sessions() as session:
        instance = session.scalar(select(Instance).where(Instance.name == 'imported'))
        peer = session.scalar(select(Peer).where(Peer.instance_id == instance.id))
        assert peer.name == expected_name


@pytest.mark.parametrize(('replacement', 'code'), [
    ('AllowedIPs = 10.77.0.2/32, 10.77.0.3/32', 'UNSUPPORTED_PEER_ALLOWED_IPS'),
    ('AllowedIPs = 10.77.0.0/24', 'UNSUPPORTED_PEER_ALLOWED_IPS'),
    ('AllowedIPs = 10.77.0.2/32\nUnknownSecret = sensitive-token', 'UNSUPPORTED_SERVER_PARAMETER'),
    ('AllowedIPs = 10.77.0.2/32\nAllowedIPs = 10.77.0.3/32', 'DUPLICATE_PARAMETER'),
])
def test_rejected_input_is_redacted(ui, config, replacement, code):
    client, sessions = ui
    text, private, public, psk = config
    login(client)
    before = snapshot(sessions)
    response = upload(client, text.replace('AllowedIPs = 10.77.0.2/32', replacement), csrf(client))
    assert response.status_code == 422
    assert code in response.text
    assert all(value not in response.text for value in (private, public, psk, 'sensitive-token'))
    assert snapshot(sessions) == before


def test_invalid_peer_key_reports_field(ui, config):
    client, sessions = ui
    text, _, public, _ = config
    login(client)
    before = snapshot(sessions)
    response = upload(client, text.replace(public, 'secret-invalid-key'), csrf(client))
    assert response.status_code == 422
    assert 'PEER_PUBLIC_KEY_INVALID' in response.text and 'peers[0].public_key' in response.text
    assert 'secret-invalid-key' not in response.text
    assert snapshot(sessions) == before


def test_rollback_after_instance_creation(ui, config, monkeypatch):
    client, sessions = ui
    login(client)
    token = csrf(client)
    before = snapshot(sessions)
    def fail(*args, **kwargs):
        raise ValueError('injected')
    monkeypatch.setattr(service, 'import_peer', fail)
    assert upload(client, config[0], token).status_code == 422
    assert snapshot(sessions) == before


@pytest.mark.parametrize('role', ['viewer', 'user'])
def test_roles_denied(ui, config, role):
    client, sessions = ui
    with sessions.begin() as session:
        webauth.create_account(session, 'roleuser', 'long-enough-password', role)
    login(client, 'roleuser')
    before = snapshot(sessions)
    assert upload(client, config[0], 'bad').status_code == 403
    assert snapshot(sessions) == before


def test_csrf_and_duplicate(ui, config):
    client, sessions = ui
    login(client)
    token = csrf(client)
    before = snapshot(sessions)
    assert upload(client, config[0], 'bad').status_code == 403
    assert snapshot(sessions) == before
    assert upload(client, config[0], token).status_code == 201
    before = snapshot(sessions)
    assert upload(client, config[0], token).status_code == 422
    assert snapshot(sessions) == before


@pytest.mark.parametrize(('addition', 'code'), [
    ('Jc = 4\n', 'DUPLICATE_PARAMETER'),
    ('DisableCookies = maybe\n', 'INVALID_BOOLEAN'),
    ('RandomTrailers = maybe\n', 'INVALID_BOOLEAN'),
    ('DisableCookies = true\n', 'UNSUPPORTED_AWG_VERSION'),
])
def test_strict_rejections(ui, config, addition, code):
    client, sessions = ui
    login(client)
    before = snapshot(sessions)
    response = upload(client, config[0].replace('[Peer]', addition + '[Peer]'), csrf(client))
    assert response.status_code == 422
    assert code in response.text
    assert snapshot(sessions) == before


@pytest.mark.parametrize('field', ['Jc = 4\n', 'S4 = 40\n', 'H1 = 10\n'])
def test_incomplete_rejected(ui, config, field):
    client, sessions = ui
    login(client)
    before = snapshot(sessions)
    response = upload(client, config[0].replace(field, ''), csrf(client))
    assert response.status_code == 422
    assert 'INCOMPLETE_OBFUSCATION' in response.text
    assert snapshot(sessions) == before


def test_previous_peer_name_survives_empty_comment(ui, config):
    client, sessions = ui
    login(client)
    text = config[0].replace('[Peer]\n', '[Peer]\n# Name = Alice\n# Name =\n')
    assert upload(client, text, csrf(client)).status_code == 201
    with sessions() as session:
        assert session.scalar(select(Peer)).name == 'Alice'


def test_late_peer_failure_rolls_back_physical_database(ui, config, monkeypatch):
    import sqlite3

    client, sessions = ui
    login(client)
    token = csrf(client)
    path = sessions.kw['bind'].url.database
    def counts():
        with sqlite3.connect(path) as connection:
            return [connection.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
                    for table in ('instances', 'peers', 'events')]
    before = counts()
    original = service.import_peer
    def fail_after_insert(*args, **kwargs):
        original(*args, **kwargs)
        raise ValueError('injected')
    monkeypatch.setattr(service, 'import_peer', fail_after_insert)
    assert upload(client, config[0], token).status_code == 422
    assert counts() == before


def test_commit_failure_rolls_back_physical_database(ui, config, monkeypatch):
    import sqlite3

    from sqlalchemy import event

    client, sessions = ui
    login(client)
    token = csrf(client)
    engine = sessions.kw['bind']
    def counts():
        with sqlite3.connect(engine.url.database) as connection:
            return [connection.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
                    for table in ('instances', 'peers', 'events')]
    before = counts()
    def fail_commit(connection):
        raise ValueError('injected')
    event.listen(engine, 'commit', fail_commit)
    try:
        assert upload(client, config[0], token).status_code == 422
    finally:
        event.remove(engine, 'commit', fail_commit)
    assert counts() == before


def test_classic_parameters_and_keys_render_after_reload(ui, crypto, config):
    from wgoctopus_orch.models import Node
    from wgoctopus_orch.renderer import render_node_state

    client, sessions = ui
    text, private, public, psk = config
    cps = {f'i{i}': f'<b 0x0{i}>' for i in range(1, 6)}
    text = text.replace('[Peer]', ''.join(f'{key.upper()} = {value}\n' for key, value in cps.items()) + '[Peer]')
    login(client)
    response = upload(client, text, csrf(client))
    assert response.status_code == 201, response.text
    with sessions.begin() as session:
        instance = session.scalar(select(Instance).where(Instance.name == 'imported'))
        node = Node(name='rendernode', ssh_host='host', ssh_user='root', mgmt_mode='push', agent_token_enc=crypto.encrypt('token'))
        session.add(node)
        session.flush()
        session.add(Placement(instance_id=instance.id, node_id=node.id, role='active'))
        node_id = node.id
    with sessions() as session:
        interface = render_node_state(session, node_id, crypto)['interfaces'][0]
        assert interface['private_key'] == private
        assert interface['mtu'] == 1400
        assert interface['peers'][0]['public_key'] == public
        assert interface['peers'][0]['preshared_key'] == psk
        expected = {'jc': 4, 'jmin': 40, 'jmax': 80, 's1': 10, 's2': 20, 's3': 30, 's4': 40,
                    'h1': '10', 'h2': '20', 'h3': '30', 'h4': '40', **cps}
        assert interface['obfuscation'] == expected
        assert session.scalar(select(Instance).where(Instance.name == 'imported')).awg_version == '2.0'


@pytest.mark.parametrize('omit_junk', [False, True])
def test_native_1_0_renders_after_reload(ui, crypto, config, omit_junk):
    from wgoctopus_orch.models import Node
    from wgoctopus_orch.renderer import render_node_state

    client, sessions = ui
    text = config[0].replace('S3 = 30\nS4 = 40\n', '')
    if omit_junk:
        text = text.replace('Jc = 4\nJmin = 40\nJmax = 80\n', '')
    login(client)
    response = upload(client, text, csrf(client))
    assert response.status_code == 201, response.text
    with sessions.begin() as session:
        instance = session.scalar(select(Instance).where(Instance.name == 'imported'))
        assert instance.awg_version == '1.0'
        node = Node(name='rendernode', ssh_host='host', ssh_user='root', mgmt_mode='push', agent_token_enc=crypto.encrypt('token'))
        session.add(node)
        session.flush()
        session.add(Placement(instance_id=instance.id, node_id=node.id, role='active'))
        node_id = node.id
    with sessions() as session:
        obf = render_node_state(session, node_id, crypto)['interfaces'][0]['obfuscation']
        assert obf == {'jc': 0 if omit_junk else 4, 'jmin': 0 if omit_junk else 40,
                       'jmax': 0 if omit_junk else 80, 's1': 10, 's2': 20, 's3': 0, 's4': 0,
                       'h1': '10', 'h2': '20', 'h3': '30', 'h4': '40'}
