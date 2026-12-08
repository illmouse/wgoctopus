import logging
import os
import stat

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from wgoctopus_orch import keystore
from wgoctopus_orch.__main__ import main
from wgoctopus_orch.api import create_app
from wgoctopus_orch.crypto import Crypto, set_default_crypto
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.models import (
    CryptoKey,
    Instance,
    Node,
    Peer,
    SshKey,
    User,
)


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in ("WGOCTOPUS_MASTER_KEY", "WGOCTOPUS_MASTER_KEY_FILE", "WGOCTOPUS_DATA_DIR"):
        monkeypatch.delenv(name, raising=False)
    set_default_crypto(None)
    yield
    set_default_crypto(None)


@pytest.fixture
def env(tmp_path):
    url = f"sqlite:///{tmp_path / 'ks.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    yield url, make_session_factory(engine), tmp_path
    engine.dispose()


def _row(factory):
    with factory() as s:
        return s.scalars(select(CryptoKey)).one()


def _legacy_node(factory, key):
    crypto = Crypto(key)
    with factory.begin() as s:
        s.add(Node(name="n", ssh_host="h", ssh_user="u", mgmt_mode="push", agent_token_enc=crypto.encrypt("tok")))
    with factory() as s:
        return s.scalar(select(Node.agent_token_enc))


def test_fresh_init_generates_file_and_row_then_reuses(env, caplog):
    _, factory, path = env
    caplog.set_level(logging.WARNING)
    crypto = keystore.load_crypto(factory, path)
    key_file = path / "master.key"
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    assert crypto.info["source"] == "generated_file"
    assert crypto.info["fingerprint"] == keystore.fingerprint(key_file.read_bytes().strip())
    assert "next to the database" in caplog.text
    row = _row(factory)
    assert row.version == 1 and row.is_active and row.kek_fingerprint == crypto.info["fingerprint"]
    token = crypto.encrypt("secret")
    again = keystore.load_crypto(factory, path)
    assert again.info["source"] == "data_dir_file"
    assert again.decrypt(token) == "secret"
    assert Crypto().decrypt(token) == "secret"  # registered default


def test_env_kek_wins_over_file(env, monkeypatch):
    _, factory, path = env
    keystore.load_crypto(factory, path)  # row wrapped with the file key
    # re-wrap with an env key through rotate
    kek = Fernet.generate_key()
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", kek.decode())
    with pytest.raises(RuntimeError, match="does not match"):
        keystore.load_crypto(factory, path)  # env wins, and it is the wrong one
    monkeypatch.delenv("WGOCTOPUS_MASTER_KEY")


def test_env_kek_on_fresh_db_does_not_create_file(env, monkeypatch):
    _, factory, path = env
    kek = Fernet.generate_key()
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", kek.decode())
    crypto = keystore.load_crypto(factory, path)
    assert crypto.info["source"] == "env"
    assert not (path / "master.key").exists()
    assert keystore.load_crypto(factory, path).info["fingerprint"] == keystore.fingerprint(kek)


def test_env_key_file_source(env, monkeypatch):
    _, factory, path = env
    key_file = path / "ext.key"
    keystore.write_key_file(key_file, Fernet.generate_key())
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY_FILE", str(key_file))
    assert keystore.load_crypto(factory, path).info["source"] == "env_file"


def test_wrong_kek_refuses_and_generates_nothing(env, monkeypatch):
    _, factory, path = env
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", Fernet.generate_key().decode())
    keystore.load_crypto(factory, path)
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", Fernet.generate_key().decode())
    with pytest.raises(RuntimeError, match="does not match the database"):
        keystore.load_crypto(factory, path)
    assert not (path / "master.key").exists()


def test_row_present_without_kek_refuses_and_creates_no_file(env, monkeypatch):
    _, factory, path = env
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", Fernet.generate_key().decode())
    keystore.load_crypto(factory, path)
    monkeypatch.delenv("WGOCTOPUS_MASTER_KEY")
    with pytest.raises(RuntimeError, match="no master key is available"):
        keystore.load_crypto(factory, path)
    assert not (path / "master.key").exists()


def test_canary_mismatch_refuses(env, monkeypatch):
    _, factory, path = env
    kek = Fernet.generate_key()
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", kek.decode())
    keystore.load_crypto(factory, path)
    with factory.begin() as s:
        s.scalars(select(CryptoKey)).one().canary = Fernet(Fernet.generate_key()).encrypt(b"x").decode()
    with pytest.raises(RuntimeError, match="does not match the database"):
        keystore.load_crypto(factory, path)


def test_unsupported_wrap_version_refuses(env, monkeypatch):
    _, factory, path = env
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", Fernet.generate_key().decode())
    keystore.load_crypto(factory, path)
    with factory.begin() as s:
        s.scalars(select(CryptoKey)).one().version = 99
    with pytest.raises(RuntimeError, match="format version"):
        keystore.load_crypto(factory, path)


def test_legacy_install_adopts_env_key_as_dek(env, monkeypatch):
    _, factory, path = env
    legacy = Fernet.generate_key()
    before = _legacy_node(factory, legacy)
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", legacy.decode())
    crypto = keystore.load_crypto(factory, path)
    assert crypto.decrypt(before) == "tok"
    with factory() as s:
        assert s.scalar(select(Node.agent_token_enc)) == before  # untouched byte for byte
    assert _row(factory).kek_fingerprint == keystore.fingerprint(legacy)
    assert not (path / "master.key").exists()
    assert keystore.load_crypto(factory, path).decrypt(before) == "tok"


def test_legacy_install_without_env_refuses(env):
    _, factory, path = env
    _legacy_node(factory, Fernet.generate_key())
    with pytest.raises(RuntimeError, match="legacy"):
        keystore.load_crypto(factory, path)
    with factory() as s:
        assert s.scalars(select(CryptoKey)).first() is None
    assert not (path / "master.key").exists()


def test_legacy_install_with_wrong_env_key_refuses(env, monkeypatch):
    _, factory, path = env
    _legacy_node(factory, Fernet.generate_key())
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", Fernet.generate_key().decode())
    with pytest.raises(RuntimeError, match="cannot decrypt"):
        keystore.load_crypto(factory, path)
    with factory() as s:
        assert s.scalars(select(CryptoKey)).first() is None


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o607])
def test_other_bits_refused(env, mode):
    _, factory, path = env
    keystore.load_crypto(factory, path)
    os.chmod(path / "master.key", mode)
    with pytest.raises(RuntimeError, match="world-readable"):
        keystore.load_crypto(factory, path)


@pytest.mark.parametrize("mode", [0o440, 0o640])
def test_group_read_logs_info_only(env, caplog, mode):
    _, factory, path = env
    keystore.load_crypto(factory, path)
    os.chmod(path / "master.key", mode)
    caplog.clear()
    caplog.set_level(logging.INFO)
    keystore.load_crypto(factory, path)
    records = [r for r in caplog.records if "by its group" in r.getMessage()]
    assert [r.levelno for r in records] == [logging.INFO]
    assert "mounted secrets" in records[0].getMessage()
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING and "group" in r.getMessage()]


def test_group_write_warns(env, caplog):
    _, factory, path = env
    keystore.load_crypto(factory, path)
    os.chmod(path / "master.key", 0o660)
    caplog.clear()
    caplog.set_level(logging.INFO)
    keystore.load_crypto(factory, path)
    records = [r for r in caplog.records if "by its group" in r.getMessage()]
    assert [r.levelno for r in records] == [logging.WARNING]


def test_invalid_env_key_and_missing_data_dir(env, monkeypatch):
    _, factory, _ = env
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", "garbage")
    with pytest.raises(RuntimeError, match="invalid WGOCTOPUS_MASTER_KEY"):
        keystore.load_crypto(factory, None)
    monkeypatch.delenv("WGOCTOPUS_MASTER_KEY")
    with pytest.raises(RuntimeError, match="WGOCTOPUS_DATA_DIR"):
        keystore.load_crypto(factory, None)


def test_data_dir_resolution(tmp_path, monkeypatch):
    assert keystore.data_dir_for(f"sqlite:///{tmp_path / 'a.db'}") == tmp_path
    assert keystore.data_dir_for("sqlite://") is None
    assert keystore.data_dir_for("postgresql://u@h/db") is None
    monkeypatch.setenv("WGOCTOPUS_DATA_DIR", str(tmp_path / "d"))
    assert keystore.data_dir_for("postgresql://u@h/db") == tmp_path / "d"


def test_rotate_env_to_file_and_file_to_file(env, monkeypatch, capsys):
    url, factory, path = env
    old = Fernet.generate_key()
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", old.decode())
    crypto = keystore.load_crypto(factory, path)
    token = crypto.encrypt("s")
    wrapped_before = _row(factory).wrapped_dek
    canary = _row(factory).canary
    assert main_cli(["rotate-master-key", "--db", url, "--generate"]) == 0
    out = capsys.readouterr().out
    new = (path / "master.key").read_bytes().strip()
    assert new.decode() not in out and old.decode() not in out
    assert keystore.fingerprint(new) in out and "update WGOCTOPUS_MASTER_KEY" in out
    assert _row(factory).wrapped_dek != wrapped_before and _row(factory).canary == canary
    monkeypatch.delenv("WGOCTOPUS_MASTER_KEY")
    assert keystore.load_crypto(factory, path).decrypt(token) == "s"
    # file -> file via supplied key
    supplied = path / "supplied.key"
    keystore.write_key_file(supplied, Fernet.generate_key())
    assert main_cli(["rotate-master-key", "--db", url, "--new-key-file", str(supplied)]) == 0
    assert (path / "master.key").read_bytes() == supplied.read_bytes()
    assert not (path / "master.key.new").exists()
    assert keystore.load_crypto(factory, path).decrypt(token) == "s"
    # file -> file via generate
    assert main_cli(["rotate-master-key", "--db", url, "--generate"]) == 0
    assert keystore.load_crypto(factory, path).decrypt(token) == "s"


def test_rotate_crash_between_commit_and_replace_recovers(env, monkeypatch):
    _, factory, path = env
    crypto = keystore.load_crypto(factory, path)
    token = crypto.encrypt("s")
    real_replace = os.replace

    def boom(*_args):
        raise OSError("crash")

    monkeypatch.setattr(keystore.os, "replace", boom)
    with pytest.raises(OSError):
        keystore.rotate_master_key(factory, path, generate=True)
    monkeypatch.setattr(keystore.os, "replace", real_replace)
    assert (path / "master.key.new").exists()
    recovered = keystore.load_crypto(factory, path)
    assert recovered.decrypt(token) == "s"
    assert not (path / "master.key.new").exists()
    assert keystore.load_crypto(factory, path).decrypt(token) == "s"


def test_rotate_error_paths(env, monkeypatch):
    _, factory, path = env
    with pytest.raises(RuntimeError, match="exactly one"):
        keystore.rotate_master_key(factory, path)
    with pytest.raises(RuntimeError, match="not available"):
        keystore.rotate_master_key(factory, path, generate=True)
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", Fernet.generate_key().decode())
    with pytest.raises(RuntimeError, match="no wrapped data key"):
        keystore.rotate_master_key(factory, path, generate=True)
    keystore.load_crypto(factory, path)
    keystore.write_key_file(path / "master.key", Fernet.generate_key())
    with pytest.raises(RuntimeError, match="already exists"):
        keystore.rotate_master_key(factory, path, generate=True)


def test_export_key(env, tmp_path, capsys):
    url, factory, path = env
    keystore.load_crypto(factory, path)
    key = (path / "master.key").read_bytes().strip()
    out = tmp_path / "export.key"
    assert main_cli(["export-key", "--db", url, "--out", str(out)]) == 0
    captured = capsys.readouterr()
    assert key.decode() not in captured.out + captured.err
    assert "apart from database backups" in captured.err
    assert stat.S_IMODE(out.stat().st_mode) == 0o600 and out.read_bytes().strip() == key
    assert main_cli(["export-key", "--db", url, "--out", str(out)]) == 1
    assert "--force" in capsys.readouterr().err
    assert main_cli(["export-key", "--db", url, "--out", str(out), "--force"]) == 0
    capsys.readouterr()
    assert main_cli(["export-key", "--db", url, "--stdout"]) == 0
    assert capsys.readouterr().out.strip() == key.decode()
    assert main_cli(["export-key", "--db", url]) == 1


def test_export_without_key_fails(env, capsys):
    url, _, _ = env
    assert main_cli(["export-key", "--db", url, "--stdout"]) == 1


def test_no_key_material_in_logs(env, caplog, capsys, monkeypatch):
    _, factory, path = env
    caplog.set_level(logging.DEBUG)
    crypto = keystore.load_crypto(factory, path)
    keystore.load_crypto(factory, path)
    key = (path / "master.key").read_bytes().strip().decode()
    dek = keystore._unwrap(_row(factory), key.encode()).decode()
    assert crypto.decrypt(crypto.encrypt("x")) == "x"
    out = capsys.readouterr()
    text = caplog.text + out.out + out.err
    assert key not in text and dek not in text


def test_deferred_crypto_requires_binding():
    deferred = keystore.DeferredCrypto()
    with pytest.raises(RuntimeError, match="not loaded"):
        deferred.encrypt("x")
    bound = Crypto(Fernet.generate_key())
    bound.info = {"source": "env"}
    deferred.bind(bound)
    assert deferred.decrypt(deferred.encrypt("x")) == "x" and deferred.info == {"source": "env"}


def test_app_real_startup_path_and_restart(tmp_path, monkeypatch):
    db = tmp_path / "app.db"
    monkeypatch.setenv("WGOCTOPUS_DATABASE_URL", f"sqlite:///{db}")
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "t")
    monkeypatch.setenv("WGOCTOPUS_RECONCILER_ENABLED", "false")
    monkeypatch.setenv("WGOCTOPUS_AGENT_IMAGE_STORE_DIR", str(tmp_path / "img"))
    headers = {"Authorization": "Bearer t"}
    with TestClient(create_app()) as client:
        assert client.app.state.key_info["source"] == "generated_file"
        response = client.post("/v1/nodes", json={"name": "n", "ssh_host": "h", "ssh_user": "root", "agent_token": "tok"}, headers=headers)
        assert response.status_code in (200, 201)
        node_id = response.json()["id"]
    key_before = (tmp_path / "master.key").read_bytes()
    set_default_crypto(None)
    with TestClient(create_app()) as client:
        assert client.app.state.key_info["source"] == "data_dir_file"
        engine = make_engine(f"sqlite:///{db}")
        with make_session_factory(engine)() as s:
            assert client.app.state.crypto.decrypt(s.get(Node, node_id).agent_token_enc) == "tok"
        engine.dispose()
    assert (tmp_path / "master.key").read_bytes() == key_before


def test_bootstrap_cli_uses_keystore(tmp_path, monkeypatch, capsys):
    url = f"sqlite:///{tmp_path / 'b.db'}"
    spec = tmp_path / "b.yaml"
    spec.write_text("version: 1\n")
    monkeypatch.setattr("sys.argv", ["x", "bootstrap", "--file", str(spec), "--db", url, "--dry-run"])
    assert main() in (0, 1)
    capsys.readouterr()
    assert (tmp_path / "master.key").exists()


def _seed_encrypted_rows(factory, crypto):
    """One row in each encrypted table; returns plaintext ciphertext pairs by table/column."""
    with factory.begin() as session:
        user = User(username="u")
        session.add(user)
        session.flush()
        instance = Instance(name="awg0", listen_port=51820, address="10.0.0.1/24",
                            private_key_enc=crypto.encrypt("instance-priv"),
                            public_key="P" * 44, obfuscation={})
        session.add(instance)
        session.flush()
        session.add(Node(name="n", ssh_host="h", ssh_user="u", mgmt_mode="push",
                         agent_token_enc=crypto.encrypt("tok"),
                         ssh_private_key_enc=crypto.encrypt("node-key"),
                         ssh_password_enc=crypto.encrypt("node-pw")))
        session.add(Peer(instance_id=instance.id, name="p", public_key="Q" * 44,
                         private_key_enc=crypto.encrypt("peer-priv"),
                         preshared_key_enc=crypto.encrypt("peer-psk"),
                         allowed_ip="10.0.0.2/32", user_id=user.id))
        session.add(SshKey(name="k", public_key="R" * 44, private_key=crypto.encrypt("ssh-priv"),
                           passphrase=crypto.encrypt("ssh-pass"), fingerprint="f",
                           source="generated", created_by="test"))
    with factory() as session:
        return {
            "instances.private_key_enc": session.scalar(select(Instance.private_key_enc)),
            "nodes.agent_token_enc": session.scalar(select(Node.agent_token_enc)),
            "nodes.ssh_private_key_enc": session.scalar(select(Node.ssh_private_key_enc)),
            "nodes.ssh_password_enc": session.scalar(select(Node.ssh_password_enc)),
            "ssh_keys.private_key": session.scalar(select(SshKey.private_key)),
            "ssh_keys.passphrase": session.scalar(select(SshKey.passphrase)),
            "peers.private_key_enc": session.scalar(select(Peer.private_key_enc)),
            "peers.preshared_key_enc": session.scalar(select(Peer.preshared_key_enc)),
        }


def test_rotate_data_key_reencrypts_and_swaps_active_row(env):
    _, factory, path = env
    old_crypto = keystore.load_crypto(factory, path)
    kek = (path / "master.key").read_bytes().strip()
    old_dek = keystore._unwrap(_row(factory), kek)
    before = _seed_encrypted_rows(factory, old_crypto)
    old_id = _row(factory).id

    result = keystore.rotate_data_key(factory, path)

    new_row = _row_active(factory)
    new_dek = keystore._unwrap(new_row, kek)
    assert new_dek != old_dek
    assert new_row.id != old_id and new_row.is_active and new_row.version == 1
    assert new_row.kek_fingerprint == keystore.fingerprint(kek)
    assert Fernet(new_dek).decrypt(new_row.canary.encode()).decode() == keystore.CANARY_PLAIN
    assert _row_by_id(factory, old_id).is_active is False
    assert result["old_fingerprint"] == keystore.fingerprint(old_dek)
    assert result["new_fingerprint"] == keystore.fingerprint(new_dek)
    assert result["reencrypted"] == {"instances": 1, "nodes": 3, "ssh_keys": 2, "peers": 2}

    new_crypto = Crypto(new_dek)
    with factory() as session:
        after = {
            "instances.private_key_enc": session.scalar(select(Instance.private_key_enc)),
            "nodes.agent_token_enc": session.scalar(select(Node.agent_token_enc)),
            "nodes.ssh_private_key_enc": session.scalar(select(Node.ssh_private_key_enc)),
            "nodes.ssh_password_enc": session.scalar(select(Node.ssh_password_enc)),
            "ssh_keys.private_key": session.scalar(select(SshKey.private_key)),
            "ssh_keys.passphrase": session.scalar(select(SshKey.passphrase)),
            "peers.private_key_enc": session.scalar(select(Peer.private_key_enc)),
            "peers.preshared_key_enc": session.scalar(select(Peer.preshared_key_enc)),
        }
    for label, ciphertext in after.items():
        assert ciphertext != before[label]
        assert new_crypto.decrypt(ciphertext) == old_crypto.decrypt(before[label])
        with pytest.raises(RuntimeError, match="decryption failed"):
            old_crypto.decrypt(ciphertext)


def test_rotate_data_key_rolls_back_on_failure(env, monkeypatch):
    _, factory, path = env
    crypto = keystore.load_crypto(factory, path)
    before = _seed_encrypted_rows(factory, crypto)
    old_id = _row(factory).id

    def boom(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(keystore, "_new_row", boom)
    with pytest.raises(RuntimeError, match="boom"):
        keystore.rotate_data_key(factory, path)

    with factory() as session:
        assert session.scalar(select(Node.agent_token_enc)) == before["nodes.agent_token_enc"]
        rows = session.scalars(select(CryptoKey)).all()
        assert [row.id for row in rows] == [old_id] and rows[0].is_active


def test_rotation_report_shape(env):
    _, factory, path = env
    crypto = keystore.load_crypto(factory, path)
    _seed_encrypted_rows(factory, crypto)

    report = keystore.rotation_report(factory)

    assert report["auto_rotated"] == {"node_ssh_keys": 1}
    assert "nodes.ssh_private_key_enc" not in report["manual_db"]
    assert report["manual_db"]["nodes.agent_token_enc"] == 1
    assert report["manual_db"]["nodes.ssh_password_enc"] == 1
    assert report["manual_db"]["instances.private_key_enc"] == 1
    assert report["manual_db"]["ssh_keys.private_key"] == 1
    assert report["manual_db"]["ssh_keys.passphrase"] == 1
    assert report["manual_db"]["peers.private_key_enc"] == 1
    assert report["manual_db"]["peers.preshared_key_enc"] == 1
    assert "node_revision_history.encrypted_state" not in report["manual_db"]
    for key in ("telegram_token", "web_admin_password", "oidc_client_secret",
                "ssh_key_file", "ssh_key_passphrase_file"):
        assert key in report["manual_external"]
    assert "master_key" not in report["manual_external"]
    assert "database_url" not in report["manual_external"]


def test_rotation_report_omits_zero_counts(env):
    _, factory, path = env
    keystore.load_crypto(factory, path)
    report = keystore.rotation_report(factory)
    assert report["auto_rotated"] == {"node_ssh_keys": 0}
    assert report["manual_db"] == {}
    assert report["manual_db_notes"] == {}


def _row_active(factory):
    with factory() as session:
        return session.scalars(
            select(CryptoKey).where(CryptoKey.is_active.is_(True)).order_by(CryptoKey.id.desc())
        ).first()


def _row_by_id(factory, row_id):
    with factory() as session:
        return session.get(CryptoKey, row_id)


def test_rotate_keys_cli_dry_run_changes_nothing(env, capsys):
    url, factory, path = env
    crypto = keystore.load_crypto(factory, path)
    _seed_encrypted_rows(factory, crypto)
    wrapped_before = _row(factory).wrapped_dek

    assert main_cli(["rotate-keys", "--db", url]) == 0

    out = capsys.readouterr().out
    assert "DRY RUN" in out and "--confirm" in out
    assert "telegram_token" in out and "auto-rotated" in out
    assert "nodes.agent_token_enc: 1" in out
    with factory() as session:
        rows = session.scalars(select(CryptoKey)).all()
        assert len(rows) == 1 and rows[0].is_active
        assert rows[0].wrapped_dek == wrapped_before


def test_rotate_keys_cli_confirm_rotates_keys_and_data(env, capsys):
    url, factory, path = env
    old_crypto = keystore.load_crypto(factory, path)
    # no per-node SSH key yet, so the SSH phase has nothing to do (no network in tests)
    with factory.begin() as session:
        session.add(Node(name="n", ssh_host="h", ssh_user="u", mgmt_mode="push",
                         agent_token_enc=old_crypto.encrypt("tok")))
    old_dek = keystore._unwrap(_row(factory), (path / "master.key").read_bytes().strip())

    assert main_cli(["rotate-keys", "--db", url, "--confirm"]) == 0

    out = capsys.readouterr().out
    assert "master key rotated" in out and "data key rotated" in out
    assert "0 rotated, 0 failed" in out and "Still needs manual rotation" in out
    new_crypto = keystore.load_crypto(factory, path)
    new_dek = keystore._unwrap(_row_active(factory), (path / "master.key").read_bytes().strip())
    assert new_dek != old_dek
    with factory() as session:
        values = session.scalars(select(Node.agent_token_enc)).all()
        assert [new_crypto.decrypt(value) for value in values] == ["tok"]
        with pytest.raises(RuntimeError, match="decryption failed"):
            old_crypto.decrypt(values[0])
        rows = session.scalars(select(CryptoKey)).all()
        assert sum(row.is_active for row in rows) == 1 and len(rows) == 2


def test_rotate_keys_cli_refuses_env_sourced_kek(env, monkeypatch, capsys):
    url, _factory, _path = env
    monkeypatch.setenv("WGOCTOPUS_MASTER_KEY", Fernet.generate_key().decode())
    assert main_cli(["rotate-keys", "--db", url, "--confirm"]) == 1
    assert "environment" in capsys.readouterr().err


def main_cli(argv):
    import sys
    old = sys.argv
    sys.argv = ["wgoctopus-orch", *argv]
    try:
        return main()
    finally:
        sys.argv = old
