import pytest

from wgoctopus_orch.importer import ImportFailure, parse_server_conf
from wgoctopus_orch.keys import generate_keypair


def test_legacy_parser_tolerates_ignored_fields_and_truncates_routes():
    private, _ = generate_keypair()
    _, public = generate_keypair()
    text = f'''[Interface]
PrivateKey = {private}
Address = 10.77.0.1/24, 2001:db8::1/64
ListenPort = 1234
ListenPort = 5678
MTU = invalid
Unknown = ignored
ignored line
[Other]
Extra = ignored
[Peer]
PublicKey = {public}
AllowedIPs = 10.77.0.0/24, 10.78.0.0/24
'''
    parsed = parse_server_conf(text)
    assert parsed.address == '10.77.0.1/24'
    assert parsed.listen_port == 5678
    assert parsed.mtu is None
    assert parsed.peers[0].allowed_ip == '10.77.0.0'
    with pytest.raises(ImportFailure):
        parse_server_conf(text, strict=True)


def test_server_conf_import_preserves_peer():
    private, public = generate_keypair()
    parsed = parse_server_conf(f"""
[Interface]
PrivateKey = {private}
Address = 10.42.0.1/24
ListenPort = 51820
[Peer]
PublicKey = {public}
AllowedIPs = 10.42.0.2/32
""")
    assert parsed.address == '10.42.0.1/24'
    assert parsed.listen_port == 51820
    assert parsed.peers[0].public_key == public
    assert parsed.peers[0].allowed_ip == '10.42.0.2'


def test_server_conf_import_rejects_duplicate_peer_addresses():
    _, public = generate_keypair()
    _, other_public = generate_keypair()
    with pytest.raises(ImportFailure, match='DUPLICATE_PEER_IP'):
        parse_server_conf(f"""
[Interface]
Address = 10.42.0.1/24
ListenPort = 51820
[Peer]
PublicKey = {public}
AllowedIPs = 10.42.0.2/32
[Peer]
PublicKey = {other_public}
AllowedIPs = 10.42.0.2/32
""")
