import sqlite3

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from test_api_web_auth import PW, build, login

from wgoctopus_orch import importer, service, webauth, webui
from wgoctopus_orch.keys import generate_keypair
from wgoctopus_orch.models import Event, Instance, Peer


@pytest.fixture
def ui(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as session:
        webauth.create_account(session, "admin", PW, "admin")
        webauth.create_account(session, "ops", PW, "operator")
        webauth.create_account(session, "view", PW, "viewer")
    with TestClient(app, follow_redirects=False) as client:
        yield client, sessions
    engine.dispose()


def _csrf(client):
    return client.get("/auth/me").json()["csrf_token"]


def _wgeasy_db(path, peers=2):
    private, public = generate_keypair()
    secrets = [private]
    with sqlite3.connect(path) as conn:
        conn.executescript("""
            CREATE TABLE interfaces_table(name TEXT, port INTEGER, private_key TEXT,
              public_key TEXT, ipv4_cidr TEXT, ipv6_cidr TEXT, mtu INTEGER,
              j_c INTEGER, j_min INTEGER, j_max INTEGER, s1 INTEGER, s2 INTEGER,
              s3 INTEGER, s4 INTEGER, h1 TEXT, h2 TEXT, h3 TEXT, h4 TEXT,
              i1 TEXT, i2 TEXT, i3 TEXT, i4 TEXT, i5 TEXT,
              header_protection_key TEXT, content_padding_addition TEXT,
              rekey_after_time TEXT, rekey_timeout TEXT, reject_after_time TEXT,
              keepalive_timeout TEXT, max_handshake_attempts TEXT,
              random_trailers INTEGER, disable_cookies TEXT);
            CREATE TABLE clients_table(id INTEGER, name TEXT, ipv4_address TEXT,
              private_key TEXT, public_key TEXT, pre_shared_key TEXT, enabled INTEGER,
              persistent_keepalive INTEGER, dns TEXT, allowed_ips TEXT, i1 TEXT, j_c INTEGER);
            CREATE TABLE user_configs_table(host TEXT, default_dns TEXT,
              default_allowed_ips TEXT, default_persistent_keepalive INTEGER,
              default_i1 TEXT, default_i2 TEXT, default_i3 TEXT, default_i4 TEXT, default_i5 TEXT);
        """)
        conn.execute("""INSERT INTO interfaces_table
            (name, port, private_key, public_key, ipv4_cidr, mtu, j_c, j_min, j_max,
             s1, s2, s3, s4, h1, h2, h3, h4)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
            "wg0", 51820, private, public, "10.10.0.0/24", 1420,
            3, 1, 5, 12, 12, 12, 12, "100-200", "300-400", "500-600", "700-800"))
        conn.execute("""INSERT INTO user_configs_table
            (host, default_dns, default_allowed_ips, default_persistent_keepalive)
            VALUES (?,?,?,?)""", (None, None, None, 25))
        for index in range(peers):
            peer_private, peer_public = generate_keypair()
            secrets.append(peer_private)
            conn.execute("""INSERT INTO clients_table
                (id, name, ipv4_address, private_key, public_key, enabled)
                VALUES (?,?,?,?,?,?)""", (
                index + 1, f"peer-{index}", f"10.10.0.{index + 2}/32",
                peer_private, peer_public, 1))
    return path.read_bytes(), secrets


def _with_peer_public_key(path, public_key):
    _wgeasy_db(path)
    with sqlite3.connect(path) as conn:
        conn.execute(
            "UPDATE clients_table SET public_key = ?, private_key = NULL WHERE id = 1",
            (public_key,),
        )
    return path.read_bytes()


def _upload(client, payload, *, action="apply", confirm=True, csrf=None, name="wg-import"):
    data = {"name": name, "action": action}
    token = _csrf(client) if csrf is None else csrf
    if token:
        data["_csrf"] = token
    if confirm:
        data["confirm"] = "on"
    return client.post(
        "/ui/instances/import/wgeasy",
        data=data,
        files={"file": ("wg-easy.db", payload)},
    )


def _counts(sessions):
    with sessions.begin() as session:
        return (
            session.scalar(select(func.count(Instance.id))),
            session.scalar(select(func.count(Peer.id))),
            session.scalar(select(func.count(Event.id)).where(Event.kind == "instance.created")),
        )


def test_wgeasy_import_requires_admin_and_csrf(ui, tmp_path):
    client, _ = ui
    payload, _ = _wgeasy_db(tmp_path / "valid.db")

    assert client.post(
        "/ui/instances/import/wgeasy",
        data={"name": "wg-import"},
        files={"file": ("wg-easy.db", payload)},
    ).status_code == 401

    login(client, "ops")
    assert _upload(client, payload).status_code == 403

    login(client)
    assert _upload(client, payload, csrf="").status_code == 403
    assert _upload(client, payload, csrf="wrong").status_code == 403


def test_wgeasy_import_is_discoverable_only_for_admins(ui):
    client, _ = ui
    login(client)
    page = client.get("/ui/instances")
    assert page.status_code == 200
    assert 'action="/ui/instances/import/wgeasy"' in page.text
    assert "Import wg-easy database" in page.text
    assert 'type="file"' in page.text

    login(client, "view")
    page = client.get("/ui/instances")
    assert page.status_code == 200
    assert 'action="/ui/instances/import/wgeasy"' not in page.text


def test_wgeasy_preview_is_read_only_and_apply_is_transactional(ui, tmp_path):
    client, sessions = ui
    payload, secrets = _wgeasy_db(tmp_path / "valid.db")
    login(client)

    preview = _upload(client, payload, action="preview", confirm=False)
    assert preview.status_code == 200
    assert "Preview OK" in preview.text and "Nothing was saved" in preview.text
    assert _counts(sessions) == (0, 0, 0)

    assert _upload(client, payload, confirm=False).status_code == 409
    assert _counts(sessions) == (0, 0, 0)

    imported = _upload(client, payload)
    assert imported.status_code == 303
    location = imported.headers["location"]
    assert location.startswith("/ui/instances/")
    assert all(secret not in imported.text for secret in secrets)
    detail = client.get(location)
    assert detail.status_code == 200
    assert all(secret not in detail.text for secret in secrets)
    with sessions.begin() as session:
        instance = session.scalar(select(Instance))
        assert instance is not None
        assert (instance.name, instance.listen_port, instance.address) == (
            "wg-import", 51820, "10.10.0.1/24")
        assert session.scalar(select(func.count(Peer.id))) == 2
        audit = session.scalar(select(Event).where(Event.kind == "web.wgeasy_import"))
        assert audit is not None
        assert audit.data == {"instance_id": instance.id, "peers": 2, "peers_enabled": 2}


def test_wgeasy_malformed_oversize_and_duplicate_write_nothing(
        ui, tmp_path, monkeypatch):
    client, sessions = ui
    login(client)

    not_sqlite = _upload(client, b"not a database")
    assert not_sqlite.status_code == 422
    assert "not a SQLite wg-easy database" in not_sqlite.text
    assert _counts(sessions) == (0, 0, 0)

    wrong_schema = tmp_path / "wrong.db"
    with sqlite3.connect(wrong_schema) as conn:
        conn.execute("CREATE TABLE unrelated(value TEXT)")
    invalid = _upload(client, wrong_schema.read_bytes())
    assert invalid.status_code == 422
    assert _counts(sessions) == (0, 0, 0)

    overflow = tmp_path / "overflow.db"
    _wgeasy_db(overflow)
    with sqlite3.connect(overflow) as conn:
        conn.execute("UPDATE interfaces_table SET port = 1e400")
    overflowed = _upload(client, overflow.read_bytes())
    assert overflowed.status_code == 422
    assert _counts(sessions) == (0, 0, 0)

    monkeypatch.setattr(webui, "WGEASY_IMPORT_MAX_BYTES", 1024)
    oversized = _upload(client, b"x" * 4096)
    assert oversized.status_code == 413
    assert _counts(sessions) == (0, 0, 0)

    monkeypatch.setattr(webui, "WGEASY_IMPORT_MAX_BYTES", 8 * 1024 * 1024)
    payload, _ = _wgeasy_db(tmp_path / "duplicate.db")
    first = _upload(client, payload)
    assert first.status_code == 303
    second = _upload(client, payload)
    assert second.status_code == 409
    assert _counts(sessions) == (1, 2, 1)


def test_wgeasy_failed_apply_rolls_back_instance_peers_and_events(ui, tmp_path, monkeypatch):
    client, sessions = ui
    login(client)
    payload, _ = _wgeasy_db(tmp_path / "apply-failure.db", peers=3)

    def fail_peer(*args, **kwargs):
        raise RuntimeError("private-key-material")

    monkeypatch.setattr(service, "import_peer", fail_peer)
    failed = _upload(client, payload)
    assert failed.status_code == 500
    assert "no changes were saved" in failed.text
    assert "private-key-material" not in failed.text
    assert _counts(sessions) == (0, 0, 0)


def test_wgeasy_import_rejects_missing_or_malformed_content_type(ui):
    client, sessions = ui
    login(client)
    url = "/ui/instances/import/wgeasy"

    assert client.post(url, content=b"x").status_code == 400
    assert client.post(url, content=b"x", headers={
        "content-type": "application/json",
    }).status_code == 400
    assert client.post(url, content=b"x", headers={
        "content-type": "multipart/form-data",
    }).status_code == 400
    assert _counts(sessions) == (0, 0, 0)


def test_wgeasy_invalid_peer_public_key_rejected_without_private_key(ui, tmp_path):
    client, sessions = ui
    _, public = generate_keypair()
    injected = public + "\nAllowedIPs = 0.0.0.0/0"
    payload = _with_peer_public_key(tmp_path / "bad-key.db", injected)
    login(client)

    response = _upload(client, payload)
    assert response.status_code == 422
    assert "PEER_PUBLIC_KEY_INVALID" in response.text
    assert "AllowedIPs = 0.0.0.0/0" not in response.text
    assert _counts(sessions) == (0, 0, 0)


def test_peer_key_validation_requires_canonical_wireguard_base64():
    _, public = generate_keypair()
    for bad in (123, "not-a-key", public + "x", public[:-1]):
        parsed = importer.ParsedInstance("test", 1, "192.0.2.1/24", "", "", {}, peers=[
            importer.ParsedPeer("peer", bad, None, "bad-psk", "192.0.2.2", True, None),
        ])
        codes = {problem.code for problem in importer.validate_parsed(parsed)}
        assert "PEER_PUBLIC_KEY_INVALID" in codes
        assert "PEER_PRESHARED_KEY_INVALID" in codes

    parsed = importer.ParsedInstance("test", 1, "192.0.2.1/24", "", "", {}, peers=[
        importer.ParsedPeer("peer", public, None, None, "192.0.2.2", True, None),
    ])
    codes = {problem.code for problem in importer.validate_parsed(parsed)}
    assert "PEER_PUBLIC_KEY_INVALID" not in codes


def test_wgeasy_preview_allows_blank_name_but_apply_requires_it(ui, tmp_path):
    client, sessions = ui
    payload, _ = _wgeasy_db(tmp_path / "blank-name.db")
    login(client)

    preview = _upload(client, payload, action="preview", confirm=False, name="")
    assert preview.status_code == 200
    assert "Preview OK" in preview.text
    assert _counts(sessions) == (0, 0, 0)

    applied = _upload(client, payload, name="")
    assert applied.status_code == 422
    assert "Enter an instance name" in applied.text
    assert _counts(sessions) == (0, 0, 0)
