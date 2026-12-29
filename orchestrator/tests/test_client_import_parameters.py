from sqlalchemy import select

from wgoctopus_orch import service
from wgoctopus_orch.importer import ParsedInstance, ParsedPeer, _client_fields, apply_parsed
from wgoctopus_orch.keys import generate_keypair
from wgoctopus_orch.models import Peer, User, UserInstanceAccess


def test_imported_client_inheritance_and_server_separation(session, crypto):
    server_private, server_public = generate_keypair()
    peer_private, peer_public = generate_keypair()
    cps = '<b 0x' + 'ab' * 1294 + '>'
    assert len(cps) == 2594
    parsed = ParsedInstance(
        'wgeasy', 51820, '10.42.0.1/24', server_private, server_public,
        {'jc': 3, 'jmin': 10, 'jmax': 100, 'i1': '<r 3>'},
        mtu=1420, endpoint_host='example.test',
        client_defaults={'jc': 5, 'jmin': 20, 'i1': '<r 4>', 'mtu': 1400},
        peers=[ParsedPeer('device', peer_public, peer_private, None, '10.42.0.2', True,
                          'alice', {'jc': 0, 'i1': cps, 'disable_cookies': False})],
    )
    instance = apply_parsed(session, parsed, 'wgtest', crypto)
    peer = session.scalar(select(Peer).where(Peer.instance_id == instance.id))
    session.commit()
    config = service.render_client_config(session, peer.id, crypto=crypto)
    assert 'Jc = 0\n' in config and 'Jmin = 20\n' in config
    assert f'I1 = {cps}\n' in config and 'MTU = 1400\n' in config
    assert 'DisableCookies = 0\n' in config
    assert instance.obfuscation['jc'] == 3 and instance.obfuscation['i1'] == '<r 3>'
    user = session.scalar(select(User).where(User.username == 'alice'))
    assert peer.user_id == user.id
    assert session.scalar(select(UserInstanceAccess).where(
        UserInstanceAccess.user_id == user.id, UserInstanceAccess.instance_id == instance.id))
    new_peer = service.add_peer(session, instance.id, 'new', crypto=crypto)
    new_config = service.render_client_config(session, new_peer.id, crypto=crypto)
    assert 'Jc = 5\n' in new_config and 'I1 = <r 4>\n' in new_config
    assert instance.obfuscation['jc'] == 3


def test_null_and_zero_client_fields():
    assert _client_fields({'j_c': 0, 'j_min': None, 'disable_cookies': 0, 'i1': ''}) == {
        'jc': 0, 'i1': '', 'disable_cookies': False}


def test_sqlite_parser_defaults_and_overrides(tmp_path):
    import sqlite3

    from wgoctopus_orch.importer import parse_wgeasy_db

    server_private, server_public = generate_keypair()
    peer_private, peer_public = generate_keypair()
    long_i1 = '<b 0x' + 'ab' * 1294 + '>'
    path = tmp_path / 'wg-easy.db'
    with sqlite3.connect(path) as db:
        db.execute('CREATE TABLE interfaces_table (name, port, private_key, public_key, ipv4_cidr, j_c, i1)')
        db.execute('INSERT INTO interfaces_table VALUES (?, ?, ?, ?, ?, ?, ?)',
                   ('wg0', 51820, server_private, server_public, '10.42.0.0/24', 3, '<r 3>'))
        db.execute('CREATE TABLE user_configs_table (host, default_j_c, default_j_min, default_i1, '
                   'default_i2, default_disable_cookies)')
        db.execute('INSERT INTO user_configs_table VALUES (?, ?, ?, ?, ?, ?)',
                   ('example.test', 5, 20, '<r 4>', 'default', 1))
        db.execute('CREATE TABLE clients_table (name, public_key, private_key, ipv4_address, enabled, '
                   'j_c, j_min, i1, i2, disable_cookies)')
        db.execute('INSERT INTO clients_table VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                   ('device', peer_public, peer_private, '10.42.0.2', 1, 0, None, long_i1, '', 0))
    parsed = parse_wgeasy_db(path)
    assert parsed.client_defaults == {'jc': 5, 'jmin': 20, 'i1': '<r 4>', 'i2': 'default',
                                      'disable_cookies': True}
    assert parsed.peers[0].client_overrides == {'jc': 0, 'i1': long_i1, 'i2': '',
                                                 'disable_cookies': False}
    assert parsed.obfuscation['jc'] == 3
    assert len(parsed.peers[0].client_overrides['i1']) == 2594


def test_client_changes_do_not_change_server_render_or_hash(session, crypto):
    from wgoctopus_orch.renderer import render_node_state

    node = service.create_node(session, 'node', '192.0.2.10', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wgtest', 51820, '10.42.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    peer = service.add_peer(session, instance.id, 'device', crypto=crypto)
    before = render_node_state(session, node.id, crypto)
    checksum = service._checksum(session, node.id, crypto)
    instance.client_defaults = {'jc': 9, 'i1': '<r 4>'}
    peer.client_overrides = {'jc': 0, 'i1': '', 'disable_cookies': False}
    session.flush()
    assert render_node_state(session, node.id, crypto) == before
    assert service._checksum(session, node.id, crypto) == checksum
    assert service.bump_revision(session, node.id, crypto) is False


def test_import_users_before_peers_preserves_identity_and_grant(tmp_path, crypto):
    import io
    import sqlite3

    from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
    from wgoctopus_orch.import_users import run_import

    legacy = tmp_path / 'users.db'
    target = tmp_path / 'target.db'
    upgrade_to_head(f'sqlite:///{target}')
    with sqlite3.connect(legacy) as db:
        db.execute('CREATE TABLE users (username, tg_id, role, config_limit, status)')
        db.execute('INSERT INTO users VALUES (?, ?, ?, ?, ?)', ('alice', 12345, 'user', 7, 'active'))
    assert run_import(legacy, db_url=str(target), out=io.StringIO()) == 0
    engine = make_engine(f'sqlite:///{target}')
    with make_session_factory(engine)() as session:
        private, public = generate_keypair()
        peer_private, peer_public = generate_keypair()
        parsed = ParsedInstance('wgeasy', 51820, '10.42.0.1/24', private, public, {},
                                endpoint_host='example.test', peers=[
                                    ParsedPeer('device', peer_public, peer_private, None,
                                               '10.42.0.2', True, 'alice')])
        instance = apply_parsed(session, parsed, 'wgtest', crypto)
        user = session.scalar(select(User).where(User.username == 'alice'))
        peer = session.scalar(select(Peer).where(Peer.instance_id == instance.id))
        grant = session.scalar(select(UserInstanceAccess).where(
            UserInstanceAccess.user_id == user.id, UserInstanceAccess.instance_id == instance.id))
        assert (user.tg_id, user.role, user.config_limit) == (12345, 'user', 7)
        assert peer.user_id == user.id and peer.owner == user.username
        assert grant is not None and grant.device_limit == 7
    engine.dispose()

def test_client_validation_rejects_bad_effective_values():
    from wgoctopus_orch.importer import _validate_client_parameters

    parsed = ParsedInstance('wgeasy', 51820, '10.42.0.1/24', '', '',
                            {'jmin': 10, 'jmax': 100})
    for invalid in ({'i1': '<bogus>'}, {'i1': '<r 4>\n[Peer]'},
                    {'jc': -1}, {'jc': True}, {'jc': '3'},
                    {'mtu': 1}, {'disable_cookies': 'false'},
                    {'jmin': 101}, {'rekey_timeout': 'bad'}, {'unknown': 1}):
        parsed.client_defaults = invalid
        assert _validate_client_parameters(parsed), list(invalid)
    parsed.client_defaults = {'jc': 0, 'i1': '', 'disable_cookies': False}
    assert not _validate_client_parameters(parsed)


def test_invalid_client_boolean_is_not_silently_coerced():
    import pytest

    from wgoctopus_orch.importer import ImportFailure

    for value in ('false', 2, [], 0.5):
        with pytest.raises(ImportFailure):
            _client_fields({'disable_cookies': value})
