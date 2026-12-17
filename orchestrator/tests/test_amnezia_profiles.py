import io
import json

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from wgoctopus_orch import importer, service
from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.keys import derive_public, generate_keypair
from wgoctopus_orch.models import Instance, Peer


@pytest.fixture
def profiles(tmp_path):
    server_private, server_public = generate_keypair()
    clients = [generate_keypair(), generate_keypair()]
    config = {"server": {"keys": {"private_key": server_private, "public_key": server_public},
                         "address": "10.42.0.1/24", "port": 51820},
              "peers": {str(i): {"public_key": public, "ip": f"10.42.0.{i + 2}"}
                        for i, (_, public) in enumerate(clients)}}
    root = tmp_path / "source"
    directory = root / "config"
    (directory / "server_peers").mkdir(parents=True)
    (directory / "config.json").write_text(json.dumps({"metadata": {"version": 1}, "container": config}))
    for i, (private, _) in enumerate(clients):
        (directory / "server_peers" / f"peer{2 - i}.conf").write_text(
            f"[Interface]\nPrivateKey = {private}\nAddress = 10.42.0.{i + 2}/{24 if i == 0 else 32}\n"
            f"DNS = 1.1.1.{i + 1}\nMTU = {1300 + i}\nI1 = <b 0x01>\n"
            f"[Peer]\nPublicKey = {server_public}\nAllowedIPs = 10.{i}.0.0/16\n"
            f"Endpoint = host{i}.example:51820\nPersistentKeepalive = {20 + i}\n"
        )
    return root, clients


def test_multi_client_round_trip(profiles, tmp_path):
    root, clients = profiles
    config_path = root / "config" / "config.json"
    config = json.loads(config_path.read_text())
    psk = generate_keypair()[0]
    config["container"]["peers"]["0"]["preshared_key"] = psk
    config_path.write_text(json.dumps(config))
    client_path = root / "config" / "server_peers" / "peer2.conf"
    client_path.write_text(client_path.read_text() + f"PresharedKey = {psk}\n")
    url = f"sqlite:///{tmp_path / 'target.db'}"
    crypto = Crypto(Fernet.generate_key())
    out = io.StringIO()
    assert importer.run_import("amnezia", root, "imported", db_url=url, crypto=crypto, out=out) == 0, out.getvalue()
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            instance = session.scalars(select(Instance)).one()
            server_private = crypto.decrypt(instance.private_key_enc)
            assert server_private == config["container"]["server"]["keys"]["private_key"]
            assert derive_public(server_private) == instance.public_key
            peers = session.scalars(select(Peer)).all()
            assert len(peers) == 2
            for i, (private, public) in enumerate(clients):
                peer = next(peer for peer in peers if peer.public_key == public)
                decrypted = crypto.decrypt(peer.private_key_enc)
                assert decrypted == private
                assert derive_public(decrypted) == public
                if i == 0:
                    assert crypto.decrypt(peer.preshared_key_enc) == psk
                result = service.render_client_config(session, peer.id, crypto=crypto)
                for expected in (f"Address = 10.42.0.{i + 2}/{24 if i == 0 else 32}", f"PrivateKey = {private}", f"DNS = 1.1.1.{i + 1}",
                                 f"MTU = {1300 + i}", "I1 = <b 0x01>",
                                 f"AllowedIPs = 10.{i}.0.0/16",
                                 f"Endpoint = host{i}.example:51820",
                                 f"PersistentKeepalive = {20 + i}"):
                    assert expected in result
    finally:
        engine.dispose()


@pytest.mark.parametrize("route", ["10.42.0.2/24", "10.42.0.2/32, 10.42.0.3/32"])
def test_reject_unsupported_server_routes(route):
    _, public = generate_keypair()
    with pytest.raises(importer.ImportFailure, match="UNSUPPORTED_PEER_ALLOWED_IPS"):
        importer.parse_server_conf(f"[Interface]\nAddress = 10.42.0.1/24\nListenPort = 51820\n"
                                   f"[Peer]\nPublicKey = {public}\nAllowedIPs = {route}\n")


def test_conflicting_psk_has_no_writes(profiles, tmp_path):
    root, _ = profiles
    path = root / "config" / "config.json"
    data = json.loads(path.read_text())
    data["container"]["peers"]["0"]["preshared_key"] = generate_keypair()[0]
    path.write_text(json.dumps(data))
    target = tmp_path / "target.db"
    out = io.StringIO()
    assert importer.run_import("amnezia", root, "test", db_url=f"sqlite:///{target}", out=out) == 1
    assert "CONFLICTING_CLIENT_PRESHARED_KEY" in out.getvalue()
    assert not target.exists()


@pytest.mark.parametrize('server,client,valid', [
    (None, None, True), ('zero', 'zero', True), ('zero', None, True),
    (None, 'zero', True), ('same', 'same', True), (None, 'same', False),
    ('same', None, False), ('same', 'other', False), ('invalid', 'invalid', False),
    ('invalid', None, False), (None, 'invalid', False), ('', 'zero', True),
    ('zero', '', True),
])
def test_client_server_psk_comparison(profiles, tmp_path, server, client, valid):
    root, clients = profiles
    keys = {'zero': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            'same': generate_keypair()[0], 'other': generate_keypair()[0],
            'invalid': 'sensitive-invalid-psk', '': ''}
    path = root / 'config' / 'config.json'
    data = json.loads(path.read_text())
    if server is not None:
        data['container']['peers']['0']['preshared_key'] = keys[server]
    path.write_text(json.dumps(data))
    path = root / 'config' / 'server_peers' / 'peer2.conf'
    if client is not None:
        path.write_text(path.read_text() + 'PresharedKey = ' + keys[client] + '\n')
    target = tmp_path / 'psk.db'
    url = f'sqlite:///{target}'
    crypto = Crypto(Fernet.generate_key())
    out = io.StringIO()
    result = importer.run_import('amnezia', root, 'test', db_url=url, crypto=crypto, out=out)
    if not valid:
        assert result == 1
        assert not target.exists()
        assert keys['invalid'] not in out.getvalue()
        code = 'PEER_PRESHARED_KEY_INVALID' if 'invalid' in (server, client) else 'CONFLICTING_CLIENT_PRESHARED_KEY'
        assert code in out.getvalue()
        return
    assert result == 0, out.getvalue()
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            peer = session.scalars(select(Peer).where(Peer.public_key == clients[0][1])).one()
            if server == 'same':
                assert crypto.decrypt(peer.preshared_key_enc) == keys['same']
                assert 'PresharedKey = ' + keys['same'] in service.render_client_config(
                    session, peer.id, crypto=crypto)
    finally:
        engine.dispose()


def test_conflicting_identity_has_no_writes(profiles, tmp_path):
    root, _ = profiles
    path = root / "config" / "server_peers" / "peer1.conf"
    text = path.read_text()
    private = next(line.split(" = ", 1)[1] for line in text.splitlines()
                   if line.startswith("PrivateKey = "))
    path.write_text(text.replace(private, generate_keypair()[0]))
    target = tmp_path / "target.db"
    out = io.StringIO()
    assert importer.run_import("amnezia", root, "test", db_url=f"sqlite:///{target}", out=out) == 1
    assert "CONFLICTING_CLIENT_IDENTITY" in out.getvalue()
    assert not target.exists()


@pytest.mark.parametrize("address", ["10.42.0.9/24", "10.42.0.2/32, 10.42.0.3/32"])
def test_invalid_client_address_has_no_writes(profiles, tmp_path, address):
    root, _ = profiles
    path = root / "config" / "server_peers" / "peer2.conf"
    path.write_text(path.read_text().replace("10.42.0.2/24", address))
    target = tmp_path / "target.db"
    out = io.StringIO()
    assert importer.run_import("amnezia", root, "test", db_url=f"sqlite:///{target}", out=out) == 1
    assert not target.exists()


@pytest.mark.parametrize("profile", [None, [], {"version": 2}, {"version": True},
                                      {"version": 1, "endpoint": {}},
                                      {"version": 1, "unknown": "x"}])
def test_invalid_imported_profile_rejected(profiles, tmp_path, profile):
    root, _ = profiles
    url = f"sqlite:///{tmp_path / 'target.db'}"
    crypto = Crypto(Fernet.generate_key())
    assert importer.run_import("amnezia", root, "test", db_url=url, crypto=crypto, out=io.StringIO()) == 0
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            peer = session.scalars(select(Peer)).first()
            peer.client_overrides = {service.IMPORTED_PROFILE_KEY: profile}
            with pytest.raises(ValueError, match="invalid imported profile"):
                service.render_client_config(session, peer.id, crypto=crypto)
    finally:
        engine.dispose()


def test_legacy_generic_overrides_are_ignored(profiles, tmp_path):
    root, _ = profiles
    url = f"sqlite:///{tmp_path / 'target.db'}"
    crypto = Crypto(Fernet.generate_key())
    assert importer.run_import("amnezia", root, "test", db_url=url, crypto=crypto, out=io.StringIO()) == 0
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            peer = session.scalars(select(Peer)).first()
            peer.client_overrides = {"endpoint": {}, "dns": {}, "allowedips": {},
                                     "persistentkeepalive": {}, "mtu": 1333}
            result = service.render_client_config(session, peer.id, endpoint_host="example.com", crypto=crypto)
            assert "Endpoint = example.com:51820" in result
            assert "AllowedIPs = 0.0.0.0/0" in result
            assert "PersistentKeepalive = 25" in result
            assert "DNS =" not in result
            assert "MTU = 1333" in result
    finally:
        engine.dispose()


@pytest.mark.parametrize("field,value", [("allowedips", "garbage"), ("allowedips", "10.0.0.1"),
    ("allowedips", "0.0.0.0/0,"), ("allowedips", ["::/0"]),
    ("endpoint", "https://example.com:443"), ("endpoint", "host:0"),
    ("endpoint", "[2001:db8::1]:65536"), ("endpoint", "host:80/path"),
    ("dns", "bad domain"), ("persistentkeepalive", "65536"),
    ("persistentkeepalive", True)])
def test_profile_semantic_invalid(field, value):
    with pytest.raises(ValueError, match="invalid imported profile"):
        service.imported_profile({service.IMPORTED_PROFILE_KEY: {"version": 1, field: value}})


def test_profile_semantic_valid():
    profile = {"version": 1, "allowedips": "0.0.0.0/0, ::/0, 10.1.2.3/24",
               "endpoint": "[2001:db8::1]:443", "dns": "1.1.1.1, 2001:db8::1, corp.example",
               "persistentkeepalive": "0"}
    assert service.imported_profile({service.IMPORTED_PROFILE_KEY: profile}) == profile


@pytest.mark.parametrize("old,new", [("AllowedIPs = 10.0.0.0/16", "AllowedIPs = nope"),
    ("Endpoint = host0.example:51820", "Endpoint = host:0"),
    ("MTU = 1300", "MTU = 0"), ("I1 = <b 0x01>", "S1 = 50")])
def test_invalid_profile_import_has_no_writes(profiles, tmp_path, old, new):
    root, _ = profiles
    path = root / "config" / "server_peers" / "peer2.conf"
    path.write_text(path.read_text().replace(old, new))
    target = tmp_path / "invalid.db"
    assert importer.run_import("amnezia", root, "test", db_url=f"sqlite:///{target}", out=io.StringIO()) == 1
    assert not target.exists()


def test_all_cps_and_ipv6_round_trip(profiles, tmp_path):
    root, clients = profiles
    path = root / "config" / "server_peers" / "peer2.conf"
    text = path.read_text().replace("I1 = <b 0x01>", chr(10).join(f"I{i} = <b 0x0{i}><r {i}>" for i in range(1, 6)))
    text = text.replace("host0.example:51820", "[2001:db8::1]:443").replace("10.0.0.0/16", "0.0.0.0/0, ::/0").replace("PersistentKeepalive = 20", "PersistentKeepalive = 0")
    path.write_text(text)
    url = f"sqlite:///{tmp_path / 'roundtrip.db'}"
    crypto = Crypto(Fernet.generate_key())
    assert importer.run_import("amnezia", root, "test", db_url=url, crypto=crypto, out=io.StringIO()) == 0
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            peer = session.scalars(select(Peer).where(Peer.public_key == clients[0][1])).one()
            result = service.render_client_config(session, peer.id, crypto=crypto)
            for i in range(1, 6):
                assert f"I{i} = <b 0x0{i}><r {i}>" in result
            assert "Endpoint = [2001:db8::1]:443" in result
            assert "AllowedIPs = 0.0.0.0/0, ::/0" in result
            assert "PersistentKeepalive = 0" in result
    finally:
        engine.dispose()


@pytest.mark.parametrize('text', [
    '{"server": {}, "server": {}}',
    '{"container": {"server": {"keys": {"secret": 1, "secret": 2}}, "peers": {}}}',
    '{"metadata": {"secret": 1, "secret": 2}}',
])
def test_duplicate_json_rejected_without_values(profiles, text):
    root, _ = profiles
    (root / 'config' / 'config.json').write_text(text)
    with pytest.raises(importer.ImportFailure, match='DUPLICATE_JSON_KEY') as error:
        importer.parse_amnezia(root)
    assert 'secret' not in str(error.value)


@pytest.mark.parametrize('section', ['server', 'keys', 'junk'])
def test_unknown_server_parameters_rejected(profiles, section):
    root, _ = profiles
    path = root / 'config' / 'config.json'
    data = json.loads(path.read_text())
    server = data['container']['server']
    target = server if section == 'server' else server.setdefault(section, {})
    target['unsupported_secret'] = 'sensitive-value'
    path.write_text(json.dumps(data))
    with pytest.raises(importer.ImportFailure, match='UNSUPPORTED_SERVER_PARAMETER') as error:
        importer.parse_amnezia(root)
    assert 'sensitive-value' not in str(error.value)


@pytest.mark.parametrize('part', ['config', 'config.json', 'server_peers', 'peer1.conf'])
def test_symlinks_rejected_before_outside_read(profiles, tmp_path, monkeypatch, part):
    from pathlib import Path

    root, _ = profiles
    path = {'config': root / 'config', 'config.json': root / 'config' / 'config.json',
            'server_peers': root / 'config' / 'server_peers',
            'peer1.conf': root / 'config' / 'server_peers' / 'peer1.conf'}[part]
    outside = tmp_path / 'outside'
    path.rename(outside)
    path.symlink_to(outside, target_is_directory=outside.is_dir())
    read_text = Path.read_text

    def guarded_read(self, *args, **kwargs):
        assert not self.resolve().is_relative_to(outside.resolve())
        return read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, 'read_text', guarded_read)
    with pytest.raises(importer.ImportFailure, match='UNSAFE_SOURCE_PATH'):
        importer.parse_amnezia(root)


@pytest.mark.parametrize('server,client,valid', [
    ({'s1': 40}, {'s1': '40'}, True),
    ({'h1': '123'}, {'h1': '123'}, True),
    ({}, {'s1': '40'}, False),
    ({}, {'h1': '123'}, False),
    ({'s1': 41}, {'s1': '40'}, False),
    ({}, {'jc': 3, 'i1': '<b 0x01>'}, True),
])
def test_shared_transport_policy(server, client, valid):
    overrides = {service.IMPORTED_PROFILE_KEY: {'version': 1}, **client}
    if valid:
        service.validate_imported_transport(overrides, server, {}, None, '2.0')
    else:
        with pytest.raises(ValueError, match='transport mismatch'):
            service.validate_imported_transport(overrides, server, {}, None, '2.0')


def test_invalid_last_peer_preserves_existing_database(profiles, tmp_path):
    import sqlite3

    root, _ = profiles
    database = tmp_path / 'existing.db'
    url = f'sqlite:///{database}'
    crypto = Crypto(Fernet.generate_key())
    assert importer.run_import('amnezia', root, 'baseline', db_url=url, crypto=crypto, out=io.StringIO()) == 0

    def snapshot():
        with sqlite3.connect(database) as connection:
            tables = connection.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
            return {name: connection.execute(f'SELECT * FROM "{name}" ORDER BY rowid').fetchall()
                    for (name,) in tables}

    before = snapshot()
    path = root / 'config' / 'server_peers' / 'peer2.conf'
    path.write_text(path.read_text().replace('AllowedIPs = 10.0.0.0/16', 'AllowedIPs = invalid'))
    out = io.StringIO()
    assert importer.run_import('amnezia', root, 'invalid', db_url=url, crypto=crypto, out=out) == 1
    assert snapshot() == before


def test_native_profiles_persist_and_render(profiles, tmp_path):
    root, clients = profiles
    json_path = root / 'config' / 'config.json'
    config = json.loads(json_path.read_text())['container']
    server = config['server']
    psk = generate_keypair()[0]
    lines = ['[Interface]', f"PrivateKey = {server['keys']['private_key']}",
             'Address = 10.42.0.1/24', 'ListenPort = 51820']
    for i, (_, public) in enumerate(clients):
        lines += ['[Peer]', f'PublicKey = {public}', f'AllowedIPs = 10.42.0.{i + 2}/32']
        if i == 0:
            lines.append(f'PresharedKey = {psk}')
    (root / 'awg0.conf').write_text('\n'.join(lines) + '\n')
    client = root / 'config' / 'server_peers' / 'peer2.conf'
    client.write_text(client.read_text() + f'PresharedKey = {psk}\n')
    json_path.unlink()
    url = f"sqlite:///{tmp_path / 'native.db'}"
    crypto = Crypto(Fernet.generate_key())
    assert importer.run_import('amnezia', root, 'native', db_url=url, crypto=crypto, out=io.StringIO()) == 0
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            peers = session.scalars(select(Peer)).all()
            assert len(peers) == 2
            for i, (private, public) in enumerate(clients):
                peer = next(peer for peer in peers if peer.public_key == public)
                assert crypto.decrypt(peer.private_key_enc) == private
                if i == 0:
                    assert crypto.decrypt(peer.preshared_key_enc) == psk
                rendered = service.render_client_config(session, peer.id, crypto=crypto)
                for expected in (f'Address = 10.42.0.{i + 2}/{24 if i == 0 else 32}',
                                 f'DNS = 1.1.1.{i + 1}', f'MTU = {1300 + i}',
                                 'I1 = <b 0x01>', f'Endpoint = host{i}.example:51820',
                                 f'AllowedIPs = 10.{i}.0.0/16', f'PersistentKeepalive = {20 + i}'):
                    assert expected in rendered
    finally:
        engine.dispose()


def test_native_ambiguous_source_and_hooks_rejected(profiles):
    root, _ = profiles
    native = root / 'awg0.conf'
    native.write_text('[Interface]\nAddress = 10.42.0.1/24\nListenPort = 51820\nPostUp = true\n')
    with pytest.raises(importer.ImportFailure, match='AMBIGUOUS_SOURCE'):
        importer.parse_amnezia(root)
    with pytest.raises(importer.ImportFailure, match='UNSUPPORTED_SERVER_PARAMETER'):
        importer.parse_amnezia(native)
