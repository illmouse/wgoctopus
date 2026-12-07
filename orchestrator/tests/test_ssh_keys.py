import logging
from types import SimpleNamespace
from unittest import mock

import asyncssh
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from test_api_web_auth import BEARER, PW, build, login

from wgoctopus_orch import keystore, ssh_keys, webauth
from wgoctopus_orch.config import Settings
from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import Event, Node, Setting, SettingHistory, SshKey
from wgoctopus_orch.ssh_pool import SshPool

PASSPHRASE = "correct-horse-battery-staple"


def make_private(passphrase=None, comment="t"):
    key = asyncssh.generate_private_key("ssh-ed25519", comment=comment)
    return key, key.export_private_key(passphrase=passphrase).decode()


@pytest.fixture
def web(tmp_path, crypto, monkeypatch):
    for name in ("WGOCTOPUS_SSH_KEY_FILE", "WGOCTOPUS_SSH_KEY_PASSPHRASE_FILE", "WGOCTOPUS_SSH_DEFAULT_KEY_ID"):
        monkeypatch.delenv(name, raising=False)
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
        webauth.create_account(s, "ops", PW, "operator")
    with TestClient(app, follow_redirects=False) as client:
        yield client, sessions, tmp_path, monkeypatch
    engine.dispose()


def node(s, **kw):
    n = Node(name=kw.pop("name", "n1"), ssh_host="h", ssh_user="u", mgmt_mode="push", agent_token_enc="x", **kw)
    s.add(n)
    s.flush()
    return n


def test_generate_lists_only_public_material(web):
    client, sessions, _tmp, _mp = web
    r = client.post("/v1/ssh-keys", json={"name": "main", "generate": True}, headers=BEARER)
    assert r.status_code == 201
    body = r.json()
    assert body["public_key"].startswith("ssh-ed25519 ") and body["fingerprint"].startswith("SHA256:")
    assert body["source"] == "generated" and body["is_default"] is False
    assert not {"private_key", "passphrase"} & body.keys()
    listed = client.get("/v1/ssh-keys", headers=BEARER).json()
    assert [k["name"] for k in listed] == ["main"] and not {"private_key", "passphrase"} & listed[0].keys()
    with sessions() as s:
        row = s.scalar(select(SshKey))
        assert row.private_key != "" and "OPENSSH PRIVATE KEY" not in row.private_key  # ciphertext, not plaintext
        assert "OPENSSH PRIVATE KEY" in client.app.state.crypto.decrypt(row.private_key)
        raw = s.execute(text("select private_key from ssh_keys")).scalar_one()
        assert "OPENSSH" not in raw


def test_import_validates_and_computes_fingerprint(web):
    client, sessions, _tmp, _mp = web
    key, pem = make_private()
    r = client.post("/v1/ssh-keys", json={"name": "imp", "private_key": pem}, headers=BEARER)
    assert r.status_code == 201 and r.json()["fingerprint"] == key.get_fingerprint() and r.json()["source"] == "imported"
    for bad in ("not a key", "", 5):
        r = client.post("/v1/ssh-keys", json={"name": "bad", "private_key": bad}, headers=BEARER)
        assert r.status_code == 422, bad
    assert client.post("/v1/ssh-keys", json={"name": "imp", "private_key": pem}, headers=BEARER).status_code == 409
    assert client.post("/v1/ssh-keys", json={"name": "x"}, headers=BEARER).status_code == 422
    assert client.post("/v1/ssh-keys", json={"name": "x", "generate": True, "private_key": pem}, headers=BEARER).status_code == 422
    assert client.post("/v1/ssh-keys", json={"name": "", "generate": True}, headers=BEARER).status_code == 422
    with sessions() as s:
        assert s.scalar(select(SshKey.name).where(SshKey.name == "bad")) is None


@pytest.mark.slow
def test_import_encrypted_key_needs_correct_passphrase(web):
    client, sessions, _tmp, _mp = web
    key, pem = make_private(PASSPHRASE)
    assert client.post("/v1/ssh-keys", json={"name": "p", "private_key": pem}, headers=BEARER).status_code == 422
    assert client.post("/v1/ssh-keys", json={"name": "p", "private_key": pem, "passphrase": "wrong"}, headers=BEARER).status_code == 422
    r = client.post("/v1/ssh-keys", json={"name": "p", "private_key": pem, "passphrase": PASSPHRASE}, headers=BEARER)
    assert r.status_code == 201 and r.json()["fingerprint"] == key.get_fingerprint()
    with sessions() as s:
        row = s.scalar(select(SshKey))
        assert row.passphrase and PASSPHRASE not in row.passphrase
        loaded = ssh_keys.load_db_key(row, client.app.state.crypto)
        assert loaded.get_fingerprint() == key.get_fingerprint()


def test_delete_guards_default_and_nodes(web):
    client, sessions, _tmp, _mp = web
    a = client.post("/v1/ssh-keys", json={"name": "a", "generate": True}, headers=BEARER).json()["id"]
    b = client.post("/v1/ssh-keys", json={"name": "b", "generate": True}, headers=BEARER).json()["id"]
    assert client.put("/v1/ssh-keys/default", json={"id": a}, headers=BEARER).json()["id"] == a
    assert client.delete(f"/v1/ssh-keys/{a}", headers=BEARER).status_code == 409
    with sessions.begin() as s:
        node(s, ssh_key_id=b)
    r = client.delete(f"/v1/ssh-keys/{b}", headers=BEARER)
    assert r.status_code == 409 and r.json()["detail"]["error"] == "in_use"
    assert client.put("/v1/ssh-keys/default", json={"id": None}, headers=BEARER).json()["id"] is None
    assert client.delete(f"/v1/ssh-keys/{a}", headers=BEARER).status_code == 204
    assert client.delete(f"/v1/ssh-keys/{a}", headers=BEARER).status_code == 404
    with sessions.begin() as s:
        s.get(Node, 1).ssh_key_id = None
    assert client.delete(f"/v1/ssh-keys/{b}", headers=BEARER).status_code == 204


def test_ids_are_never_reused(web):
    client, _sessions, _tmp, _mp = web
    a = client.post("/v1/ssh-keys", json={"name": "a", "generate": True}, headers=BEARER).json()["id"]
    assert client.delete(f"/v1/ssh-keys/{a}", headers=BEARER).status_code == 204
    b = client.post("/v1/ssh-keys", json={"name": "b", "generate": True}, headers=BEARER).json()["id"]
    assert b > a


def test_default_is_a_live_setting_and_validates(web):
    client, sessions, _tmp, _mp = web
    app_settings = client.app.state.settings
    assert client.put("/v1/ssh-keys/default", json={"id": 99}, headers=BEARER).status_code == 404
    for bad in ("1", True, 1.5):
        assert client.put("/v1/ssh-keys/default", json={"id": bad}, headers=BEARER).status_code == 422
    a = client.post("/v1/ssh-keys", json={"name": "a", "generate": True}, headers=BEARER).json()["id"]
    state = client.put("/v1/ssh-keys/default", json={"id": a}, headers=BEARER).json()
    assert state == {"id": a, "locked": False, "env_key_file_configured": False, "env_key_file_available": False}
    assert app_settings.ssh_default_key_id == a and client.get("/v1/ssh-keys", headers=BEARER).json()[0]["is_default"]
    with sessions() as s:
        assert s.get(Setting, "ssh_default_key_id").value == a
        kinds = [e.kind for e in s.scalars(select(Event))]
        assert "ssh_key.default_changed" in kinds and "ssh_key.created" in kinds
    client.put("/v1/ssh-keys/default", json={"id": None}, headers=BEARER)
    assert app_settings.ssh_default_key_id is None


def test_env_key_file_wins_and_locks_default(web):
    client, sessions, tmp, mp = web
    a = client.post("/v1/ssh-keys", json={"name": "a", "generate": True}, headers=BEARER).json()["id"]
    key, pem = make_private()
    path = tmp / "env_key"
    path.write_text(pem)
    mp.setenv("WGOCTOPUS_SSH_KEY_FILE", str(path))
    client.app.state.settings.reload()
    state = client.get("/v1/ssh-keys/default", headers=BEARER).json()
    assert state["locked"] and state["env_key_file_available"]
    r = client.put("/v1/ssh-keys/default", json={"id": a}, headers=BEARER)
    assert r.status_code == 409 and r.json()["detail"]["error"] == "locked"
    assert client.put("/v1/ssh-keys/default", json={"id": None}, headers=BEARER).status_code == 409
    # explicit import only on request
    with sessions() as s:
        assert s.scalar(select(SshKey).where(SshKey.source == "imported")) is None
    r = client.post("/v1/ssh-keys/import-file", json={"name": "from-file"}, headers=BEARER)
    assert r.status_code == 201 and r.json()["fingerprint"] == key.get_fingerprint() and r.json()["source"] == "imported"
    assert "private_key" not in r.json()
    assert client.post("/v1/ssh-keys/import-file", json={"name": "from-file"}, headers=BEARER).status_code == 409
    path.unlink()
    assert client.post("/v1/ssh-keys/import-file", json={"name": "other"}, headers=BEARER).status_code == 409
    assert not client.get("/v1/ssh-keys/default", headers=BEARER).json()["env_key_file_available"]


def test_import_file_with_passphrase_file(web):
    client, _sessions, tmp, mp = web
    key, pem = make_private(PASSPHRASE)
    (tmp / "k").write_text(pem)
    (tmp / "pp").write_text(PASSPHRASE + "\n")
    mp.setenv("WGOCTOPUS_SSH_KEY_FILE", str(tmp / "k"))
    mp.setenv("WGOCTOPUS_SSH_KEY_PASSPHRASE_FILE", str(tmp / "pp"))
    client.app.state.settings.reload()
    r = client.post("/v1/ssh-keys/import-file", json={}, headers=BEARER)
    assert r.status_code == 201 and r.json()["name"] == ssh_keys.DEFAULT_FILE_KEY_NAME
    assert r.json()["fingerprint"] == key.get_fingerprint()


def test_requires_admin(web):
    client, _sessions, _tmp, _mp = web
    assert client.get("/v1/ssh-keys").status_code in (401, 403)
    assert client.post("/v1/ssh-keys", json={"name": "x", "generate": True}).status_code in (401, 403)
    login(client, "ops")
    token = client.get("/auth/me").json()["csrf_token"]
    for method, url, kw in (("get", "/v1/ssh-keys", {}), ("post", "/v1/ssh-keys", {"json": {"name": "x", "generate": True}}),
                            ("put", "/v1/ssh-keys/default", {"json": {"id": None}}), ("delete", "/v1/ssh-keys/1", {})):
        r = getattr(client, method)(url, headers={"X-CSRF-Token": token}, **kw)
        assert r.status_code == 403, (method, url)
    page = client.get("/ui/ssh-keys")
    assert page.status_code == 403
    assert client.post("/ui/ssh-keys", content="").status_code in (401, 403)


def test_nothing_secret_leaks_anywhere(web, caplog):
    client, sessions, _tmp, _mp = web
    caplog.set_level(logging.DEBUG)
    _key, pem = make_private(PASSPHRASE, comment="leak")
    body = pem.split("\n")[1]  # a line of the base64 private body
    assert client.post("/v1/ssh-keys", json={"name": "k", "private_key": pem, "passphrase": PASSPHRASE}, headers=BEARER).status_code == 201
    gen = client.post("/v1/ssh-keys", json={"name": "g", "generate": True}, headers=BEARER).json()
    client.put("/v1/ssh-keys/default", json={"id": gen["id"]}, headers=BEARER)
    bad = client.post("/v1/ssh-keys", json={"name": "z", "private_key": pem + "junk"}, headers=BEARER)
    secrets = [PASSPHRASE, body]
    with sessions() as s:
        gen_row = s.scalar(select(SshKey).where(SshKey.name == "g"))
        secrets.append(client.app.state.crypto.decrypt(gen_row.private_key).split("\n")[1])
        events = repr([(e.kind, e.subject, e.data) for e in s.scalars(select(Event))])
        history = repr([(h.old_value, h.new_value) for h in s.scalars(select(SettingHistory))])
        dump = repr([(r.private_key, r.passphrase) for r in s.scalars(select(SshKey))])
    login(client)
    pages = [bad.text, client.get("/v1/ssh-keys", headers=BEARER).text, client.get("/v1/ssh-keys/default", headers=BEARER).text,
             client.get("/ui/ssh-keys").text, client.get("/v1/events", headers=BEARER).text,
             client.get("/v1/settings", headers=BEARER).text if client.get("/v1/settings", headers=BEARER).status_code == 200 else "",
             events, history, caplog.text]
    for secret in secrets:
        assert secret
        for blob in [*pages, dump]:
            assert secret not in blob
    assert "PRIVATE KEY" not in "".join(pages)
    assert "ssh_key.created" in events and "ssh_key.default_changed" in events


def test_ui_page_and_actions(web):
    client, sessions, tmp, mp = web
    assert client.get("/ui/ssh-keys").status_code in (303, 401)
    login(client)
    csrf = client.get("/auth/me").json()["csrf_token"]
    page = client.get("/ui/ssh-keys")
    assert page.status_code == 200 and "/ui/ssh-keys" in client.get("/ui/").text
    assert "import-file" not in page.text  # no key file configured -> no button
    r = client.post("/ui/ssh-keys", data={"_csrf": csrf, "mode": "generate", "name": "ui-key"})
    assert r.status_code == 303
    assert client.post("/ui/ssh-keys", data={"mode": "generate", "name": "x"}).status_code == 403  # csrf
    page = client.get("/ui/ssh-keys")
    assert "ui-key" in page.text and "ssh-ed25519" in page.text
    _key, pem = make_private(PASSPHRASE)
    r = client.post("/ui/ssh-keys", data={"_csrf": csrf, "mode": "import", "name": "imp", "private_key": pem, "passphrase": "nope"})
    assert r.status_code == 422 and PASSPHRASE not in r.text and pem.split("\n")[1] not in r.text
    r = client.post("/ui/ssh-keys", data={"_csrf": csrf, "mode": "import", "name": "imp", "private_key": pem, "passphrase": PASSPHRASE})
    assert r.status_code == 303
    with sessions() as s:
        ids = {k.name: k.id for k in s.scalars(select(SshKey))}
    assert client.post("/ui/ssh-keys/default", data={"_csrf": csrf, "id": str(ids["imp"])}).status_code == 303
    page = client.get("/ui/ssh-keys")
    assert pem.split("\n")[1] not in page.text and PASSPHRASE not in page.text
    r = client.post(f"/ui/ssh-keys/{ids['imp']}/delete", data={"_csrf": csrf})
    assert r.status_code == 409
    assert client.post("/ui/ssh-keys/default", data={"_csrf": csrf, "id": ""}).status_code == 303
    assert client.post(f"/ui/ssh-keys/{ids['imp']}/delete", data={"_csrf": csrf}).status_code == 303
    assert client.post("/ui/ssh-keys/default", data={"_csrf": csrf, "id": "abc"}).status_code == 422
    # explicit button appears only when the file exists
    path = tmp / "kf"
    mp.setenv("WGOCTOPUS_SSH_KEY_FILE", str(path))
    client.app.state.settings.reload()
    assert "/ui/ssh-keys/import-file" not in client.get("/ui/ssh-keys").text
    path.write_text(make_private()[1])
    assert "/ui/ssh-keys/import-file" in client.get("/ui/ssh-keys").text
    assert client.post("/ui/ssh-keys/import-file", data={"_csrf": csrf, "name": "kf"}).status_code == 303
    with sessions() as s:
        assert s.scalar(select(SshKey).where(SshKey.name == "kf")) is not None


def test_node_exposes_and_validates_ssh_key_id(web):
    client, _sessions, _tmp, _mp = web
    key_id = client.post("/v1/ssh-keys", json={"name": "a", "generate": True}, headers=BEARER).json()["id"]
    created = client.post("/v1/nodes", json={"name": "nn", "ssh_host": "h", "ssh_user": "u", "agent_token": "t" * 16},
                          headers=BEARER)
    assert created.status_code == 201, created.text
    nid = created.json()["id"]
    assert created.json()["ssh_key_id"] is None
    assert client.patch(f"/v1/nodes/{nid}", json={"ssh_key_id": 999}, headers=BEARER).status_code == 422
    r = client.patch(f"/v1/nodes/{nid}", json={"ssh_key_id": key_id}, headers=BEARER)
    assert r.status_code == 200 and r.json()["ssh_key_id"] == key_id


# -- resolver ----------------------------------------------------------------------------------

@pytest.fixture
def db(tmp_path):
    url = f"sqlite:///{tmp_path / 'r.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    yield make_session_factory(engine), tmp_path
    engine.dispose()


def test_resolution_order(db, crypto):
    sessions, tmp = db
    node_key, node_pem = make_private()
    env_key, env_pem = make_private()
    (tmp / "env").write_text(env_pem)
    with sessions.begin() as s:
        row = ssh_keys.generate_key(s, "d", "t", crypto)
        key_id, db_fp = row.id, row.fingerprint
    other = SimpleNamespace(ssh_private_key_enc=None, ssh_key_id=key_id)  # no own key: ssh_key_id applies before env/default
    with_key = SimpleNamespace(ssh_private_key_enc=crypto.encrypt(node_pem), ssh_key_id=None)
    only_db = Settings(ssh_default_key_id=key_id)
    both = Settings(ssh_default_key_id=key_id, ssh_key_file=str(tmp / "env"))
    assert ssh_keys.resolve_client_key(with_key, both, crypto, sessions).fingerprint == node_key.get_fingerprint()
    assert ssh_keys.resolve_client_key(with_key, both, crypto, sessions).source == "node"
    r = ssh_keys.resolve_client_key(other, both, crypto, sessions)  # ssh_key_id beats env file and default
    assert (r.source, r.fingerprint) == ("node_key_id", db_fp)
    assert ssh_keys.resolve_client_key(SimpleNamespace(ssh_private_key_enc=crypto.encrypt(node_pem), ssh_key_id=key_id),
                                       both, crypto, sessions).source == "node"
    none = SimpleNamespace(ssh_private_key_enc=None, ssh_key_id=None)
    r = ssh_keys.resolve_client_key(none, both, crypto, sessions)
    assert (r.source, r.fingerprint) == ("env_file", env_key.get_fingerprint())
    r = ssh_keys.resolve_client_key(none, only_db, crypto, sessions)
    assert (r.source, r.fingerprint) == ("db_default", db_fp)
    assert ssh_keys.resolve_client_key(none, Settings(), crypto, sessions) is None
    assert ssh_keys.resolve_client_key(none, Settings(ssh_default_key_id=999), crypto, sessions) is None
    with pytest.raises(ssh_keys.SshKeyError):
        ssh_keys.resolve_client_key(SimpleNamespace(ssh_private_key_enc=None, ssh_key_id=999), both, crypto, sessions)
    assert ssh_keys.resolve_global_key(only_db, crypto, None) is None  # no session factory -> cannot read the database


def test_env_key_file_passphrase_is_applied(db, crypto):
    _sessions, tmp = db
    key, pem = make_private(PASSPHRASE)
    (tmp / "k").write_text(pem)
    (tmp / "pp").write_text(PASSPHRASE + "\n")
    s = Settings(ssh_key_file=str(tmp / "k"), ssh_key_passphrase_file=str(tmp / "pp"))
    assert ssh_keys.env_file_key(s).fingerprint == key.get_fingerprint()


def pool_node():
    return SimpleNamespace(id=1, ssh_host="h", ssh_port=22, ssh_user="u", agent_port=18080,
                           ssh_private_key_enc=None, ssh_password_enc=None, ssh_key_id=None)


@pytest.mark.asyncio
async def test_pool_dials_with_database_key_and_detects_change(db, crypto):
    sessions, _tmp = db
    with sessions.begin() as s:
        first = ssh_keys.generate_key(s, "one", "t", crypto)
        second = ssh_keys.generate_key(s, "two", "t", crypto)
        first_id, first_fp, second_id = first.id, first.fingerprint, second.id
    settings = Settings(ssh_default_key_id=first_id)
    pool = SshPool(settings, crypto, session_factory=sessions)
    fp_one = pool._fingerprint(pool_node())
    pool.settings = Settings(ssh_default_key_id=second_id)
    assert pool._fingerprint(pool_node()) != fp_one  # a key change reconnects
    pool.settings = settings
    conn = mock.AsyncMock()
    conn.forward_local_port = mock.AsyncMock(return_value=mock.Mock())
    with mock.patch("wgoctopus_orch.ssh_pool.asyncssh.connect", mock.AsyncMock(return_value=conn)) as connect, \
            mock.patch("wgoctopus_orch.transport.host_key_client", mock.Mock()):
        await pool._dial(pool_node())
    keys = connect.call_args.kwargs["client_keys"]
    assert len(keys) == 1 and keys[0].get_fingerprint() == first_fp


@pytest.mark.asyncio
async def test_pool_without_any_key_still_fails(db, crypto):
    sessions, _tmp = db
    pool = SshPool(Settings(), crypto, session_factory=sessions)
    with pytest.raises(ValueError, match="SSH key"):
        await pool._dial(pool_node())


# -- keystore ----------------------------------------------------------------------------------

def test_ssh_key_columns_are_covered_by_the_keystore():
    assert {("ssh_keys", "private_key"), ("ssh_keys", "passphrase")} <= set(keystore.ENCRYPTED_COLUMNS)


@pytest.mark.slow
def test_legacy_adoption_sees_ssh_key_ciphertext_and_rotation_keeps_it_readable(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'ks.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    factory = make_session_factory(engine)
    legacy = Fernet.generate_key()
    legacy_crypto = Crypto(legacy)
    _key, pem = make_private(PASSPHRASE)
    with factory.begin() as s:  # a database whose only encrypted data is an ssh_keys row
        ssh_keys.import_key(s, "k", pem, PASSPHRASE, "t", legacy_crypto)
    monkeypatch.delenv("WGOCTOPUS_MASTER_KEY", raising=False)
    with pytest.raises(RuntimeError, match="legacy"):  # ssh_keys ciphertext alone marks the data as pre-envelope
        keystore.load_crypto(factory, tmp_path)
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", legacy.decode())
    crypto = keystore.load_crypto(factory, tmp_path)  # the env key is adopted as the data key
    with factory() as s:
        assert ssh_keys.load_db_key(s.scalar(select(SshKey)), crypto).get_fingerprint() == _key.get_fingerprint()
    keystore.rotate_master_key(factory, tmp_path, generate=True)
    monkeypatch.delenv("WGOCTOPUS_MASTER_KEY")
    rotated = keystore.load_crypto(factory, tmp_path)
    with factory() as s:
        assert ssh_keys.load_db_key(s.scalar(select(SshKey)), rotated).get_fingerprint() == _key.get_fingerprint()
    engine.dispose()
