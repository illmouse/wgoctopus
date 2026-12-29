import io
import json

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from wgoctopus_orch import importer
from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.keys import generate_keypair
from wgoctopus_orch.models import Event, Instance, Peer


@pytest.fixture
def source(tmp_path):
    server_private, server_public = generate_keypair()
    peer_private, peer_public = generate_keypair()
    config = {
        "server": {
            "keys": {"private_key": server_private, "public_key": server_public},
            "address": "10.42.0.1/24",
            "port": 51820,
        },
        "peers": {
            "one": {
                "name": "one",
                "public_key": peer_public,
                "private_key": peer_private,
                "ip": "10.42.0.2",
            }
        },
    }
    config_dir = tmp_path / "source" / "config"
    config_dir.mkdir(parents=True)
    (config_dir / "config.json").write_text(json.dumps(config))
    return config_dir.parent


def test_import_persists_instance_peer_and_events(source, tmp_path):
    url = f"sqlite:///{tmp_path / 'target.db'}"
    upgrade_to_head(url)
    out = io.StringIO()
    crypto = Crypto(Fernet.generate_key())
    config = json.loads((source / "config" / "config.json").read_text())
    assert importer.run_import(
        "amnezia", source, "imported", db_url=url,
        crypto=crypto, out=out,
    ) == 0
    assert "mode: COMMITTED" in out.getvalue()
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            instance = session.scalar(select(Instance).where(Instance.name == "imported"))
            assert instance is not None
            peers = session.scalars(select(Peer).where(Peer.instance_id == instance.id)).all()
            assert len(peers) == 1
            assert peers[0].name == "one"
            assert crypto.decrypt(instance.private_key_enc) == config["server"]["keys"]["private_key"]
            assert crypto.decrypt(peers[0].private_key_enc) == config["peers"]["one"]["private_key"]
            assert instance.private_key_enc != config["server"]["keys"]["private_key"]
            assert peers[0].private_key_enc != config["peers"]["one"]["private_key"]
            assert session.scalars(select(Event)).all()
    finally:
        engine.dispose()


def test_import_rolls_back_flushed_rows_on_failure(source, tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'target.db'}"
    upgrade_to_head(url)
    apply = importer.apply_parsed
    calls = 0

    def fail_after_destination_apply(*args):
        nonlocal calls
        calls += 1
        instance = apply(*args)
        if calls == 2:
            raise RuntimeError("injected failure")
        return instance

    monkeypatch.setattr(importer, "apply_parsed", fail_after_destination_apply)
    out = io.StringIO()
    assert importer.run_import(
        "amnezia", source, "imported", db_url=url,
        crypto=Crypto(Fernet.generate_key()), out=out,
    ) == 1
    assert "result: FAILED:APPLY_FAILED:RuntimeError" in out.getvalue()
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            assert not session.scalars(select(Instance)).all()
            assert not session.scalars(select(Peer)).all()
            assert not session.scalars(select(Event)).all()
    finally:
        engine.dispose()


def database_snapshot(url):
    from sqlalchemy import MetaData

    engine = make_engine(url)
    try:
        metadata = MetaData()
        metadata.reflect(engine)
        with engine.connect() as connection:
            return {
                name: sorted((tuple(row) for row in connection.execute(table.select())), key=repr)
                for name, table in metadata.tables.items()
            }
    finally:
        engine.dispose()


def test_dry_run_does_not_create_destination(source, tmp_path):
    target = tmp_path / 'untouched.db'
    out = io.StringIO()
    assert importer.run_import(
        'amnezia', source, 'imported', dry_run=True, db_url=f'sqlite:///{target}', out=out
    ) == 0
    assert 'mode: DRY-RUN' in out.getvalue()
    assert not target.exists()


@pytest.mark.parametrize('name', ['existing', 'different'])
def test_duplicate_name_or_port_preserves_destination(source, tmp_path, name):
    url = f"sqlite:///{tmp_path / 'target.db'}"
    upgrade_to_head(url)
    crypto = Crypto(Fernet.generate_key())
    assert importer.run_import('amnezia', source, 'existing', db_url=url, crypto=crypto, out=io.StringIO()) == 0
    before = database_snapshot(url)
    config_path = source / 'config' / 'config.json'
    config = json.loads(config_path.read_text())
    if name == 'existing':
        config['server']['port'] = 51821
        config_path.write_text(json.dumps(config))
    out = io.StringIO()
    assert importer.run_import('amnezia', source, name, db_url=url, crypto=crypto, out=out) == 2
    assert 'result: FAILED:DUPLICATE_INSTANCE' in out.getvalue()
    assert database_snapshot(url) == before


@pytest.mark.parametrize('failure_point', ['apply', 'commit'])
def test_failure_preserves_existing_rows_and_rolls_back_ownership(source, tmp_path, monkeypatch, failure_point):
    from sqlalchemy.orm import Session

    url = f"sqlite:///{tmp_path / 'target.db'}"
    upgrade_to_head(url)
    crypto = Crypto(Fernet.generate_key())
    parse = importer.parse_amnezia
    owner = 'oldowner'

    def parse_with_owner(path):
        parsed = parse(path)
        parsed.peers[0].owner = owner
        return parsed

    monkeypatch.setattr(importer, 'parse_amnezia', parse_with_owner)
    config_path = source / 'config' / 'config.json'
    config = json.loads(config_path.read_text())
    config['server']['port'] = 51821
    config_path.write_text(json.dumps(config))
    assert importer.run_import('amnezia', source, 'existing', db_url=url, crypto=crypto, out=io.StringIO()) == 0
    before = database_snapshot(url)
    owner = 'newowner'
    config['server']['port'] = 51820
    config_path.write_text(json.dumps(config))

    if failure_point == 'apply':
        apply = importer.apply_parsed

        def fail_apply(session, *args):
            result = apply(session, *args)
            if str(session.bind.url) == url:
                raise RuntimeError('injected apply failure')
            return result

        monkeypatch.setattr(importer, 'apply_parsed', fail_apply)
    else:
        commit = Session.commit

        def fail_commit(session):
            if str(session.bind.url) == url:
                raise RuntimeError('injected commit failure')
            return commit(session)

        monkeypatch.setattr(Session, 'commit', fail_commit)

    out = io.StringIO()
    assert importer.run_import('amnezia', source, 'imported', db_url=url, crypto=crypto, out=out) == 1
    expected = ('FAILED:APPLY_FAILED:RuntimeError' if failure_point == 'apply'
                else 'UNKNOWN:COMMIT_OUTCOME_UNKNOWN')
    assert f'result: {expected}' in out.getvalue()
    assert database_snapshot(url) == before


@pytest.mark.parametrize("wrapped", [False, True])
@pytest.mark.parametrize("migrate", [True, False])
def test_injected_crypto_verified_before_import(source, tmp_path, wrapped, migrate, monkeypatch):
    monkeypatch.setenv("WGOCTOPUS_AUTO_MIGRATE", str(migrate).lower())
    from wgoctopus_orch import keystore, ownership

    url = "sqlite:///" + str(tmp_path / "target.db")
    upgrade_to_head(url)
    if wrapped:
        engine = make_engine(url)
        try:
            crypto = keystore.load_crypto(make_session_factory(engine), tmp_path)
        finally:
            engine.dispose()
    else:
        crypto = Crypto(Fernet.generate_key())
    assert importer.run_import("amnezia", source, "existing", db_url=url, crypto=crypto, out=io.StringIO()) == 0
    before = database_snapshot(url)
    out = io.StringIO()
    wrong = Crypto(Fernet.generate_key())
    assert importer.run_import("amnezia", source, "different", db_url=url, crypto=wrong, out=out) == 1
    assert "IMPORT_FAILED:KeyVerificationFailure" in out.getvalue()
    assert database_snapshot(url) == before
    with ownership.acquire(url):
        out = io.StringIO()
        assert importer.run_import("amnezia", source, "different", db_url=url, crypto=crypto, out=out) == 1
        assert "IMPORT_FAILED:OwnershipBusy" in out.getvalue()
    assert database_snapshot(url) == before


@pytest.mark.parametrize('matching', [False, True])
def test_empty_legacy_import_checks_configured_key(source, tmp_path, monkeypatch, matching):
    key = Fernet.generate_key()
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', key.decode())
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    url = f"sqlite:///{tmp_path / 'legacy.db'}"
    upgrade_to_head(url)
    before = database_snapshot(url)
    out = io.StringIO()
    injected = Crypto(key if matching else Fernet.generate_key())
    result = importer.run_import('amnezia', source, 'imported', db_url=url, crypto=injected, out=out)
    assert result == (0 if matching else 1)
    if not matching:
        assert 'IMPORT_FAILED:KeyVerificationFailure' in out.getvalue()
        assert database_snapshot(url) == before


def test_import_rejects_empty_wrapped_canary(source, tmp_path, monkeypatch):
    from wgoctopus_orch import keystore
    from wgoctopus_orch.models import CryptoKey

    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    url = f"sqlite:///{tmp_path / 'target.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    try:
        factory = make_session_factory(engine)
        crypto = keystore.load_crypto(factory, tmp_path)
        with factory.begin() as session:
            session.scalar(select(CryptoKey)).canary = ''
    finally:
        engine.dispose()
    before = database_snapshot(url)
    out = io.StringIO()
    assert importer.run_import('amnezia', source, 'imported', db_url=url, crypto=crypto, out=out) == 1
    assert 'IMPORT_FAILED:KeyVerificationFailure' in out.getvalue()
    assert database_snapshot(url) == before


def test_fresh_import_initializes_crypto_before_transaction(source, tmp_path, monkeypatch):
    from wgoctopus_orch import keystore
    from wgoctopus_orch.models import CryptoKey

    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    monkeypatch.delenv('WGOCTOPUS_DATA_DIR', raising=False)
    url = f"sqlite:///{tmp_path / 'target.db'}"
    upgrade_to_head(url)
    out = io.StringIO()
    assert importer.run_import('amnezia', source, 'imported', db_url=url, out=out) == 0, out.getvalue()
    engine = make_engine(url)
    try:
        factory = make_session_factory(engine)
        crypto = keystore.load_crypto(factory, tmp_path)
        with factory() as session:
            assert session.scalar(select(CryptoKey)) is not None
            instance = session.scalar(select(Instance))
            assert crypto.decrypt(instance.private_key_enc)
    finally:
        engine.dispose()


def test_duplicate_does_not_initialize_key(source, tmp_path, monkeypatch):
    key = Fernet.generate_key()
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', key.decode())
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    url = f"sqlite:///{tmp_path / 'target.db'}"
    upgrade_to_head(url)
    assert importer.run_import('amnezia', source, 'existing', db_url=url,
                               crypto=Crypto(key), out=io.StringIO()) == 0
    engine = make_engine(url)
    try:
        with make_session_factory(engine).begin() as session:
            session.scalar(select(Instance)).private_key_enc = ''
            session.scalar(select(Peer)).private_key_enc = ''
    finally:
        engine.dispose()
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY')

    def unexpected_init(*args):
        pytest.fail('duplicate must not initialize crypto')
    monkeypatch.setattr(importer, 'load_crypto', unexpected_init)
    out = io.StringIO()
    assert importer.run_import('amnezia', source, 'existing', db_url=url, out=out) == 2
    assert 'DUPLICATE_INSTANCE' in out.getvalue()
    assert not (tmp_path / 'master.key').exists()


@pytest.mark.parametrize('canary', [None, '', 'missing'])
def test_malformed_canary_is_sanitized(canary):
    from types import SimpleNamespace
    from wgoctopus_orch import keystore

    key = Fernet.generate_key()
    dek = Fernet.generate_key()
    row = SimpleNamespace(version=keystore.WRAP_VERSION, wrapped_dek=keystore._wrap(key, dek))
    if canary != 'missing':
        row.canary = canary
    with pytest.raises(keystore.KeyUnwrapError) as error:
        keystore._unwrap(row, key)
    assert str(error.value) == keystore._MISMATCH
    assert error.value.__cause__ is None


def test_ambiguous_key_commit_retains_key(source, tmp_path, monkeypatch):
    from sqlalchemy.orm import Session
    from wgoctopus_orch.models import CryptoKey

    for name in ('WGOCTOPUS_MASTER_KEY', 'WGOCTOPUS_MASTER_KEY_FILE', 'WGOCTOPUS_DATA_DIR'):
        monkeypatch.delenv(name, raising=False)
    url = f"sqlite:///{tmp_path / 'target.db'}"
    upgrade_to_head(url)
    commit = Session.commit

    def commit_then_fail(session):
        is_key = any(isinstance(item, CryptoKey) for item in session.new)
        result = commit(session)
        if is_key:
            raise RuntimeError('simulated lost commit acknowledgement')
        return result

    monkeypatch.setattr(Session, 'commit', commit_then_fail)
    out = io.StringIO()
    assert importer.run_import('amnezia', source, 'imported', db_url=url, out=out) == 1
    assert 'MASTER_KEY_MISSING' in out.getvalue()
    assert (tmp_path / 'master.key').is_file()
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            assert session.scalar(select(CryptoKey)) is not None
    finally:
        engine.dispose()


def test_commit_then_raise_is_unknown_and_retry_does_not_duplicate(source, tmp_path, monkeypatch):
    from sqlalchemy.orm import Session

    url = f"sqlite:///{tmp_path / 'target.db'}"
    upgrade_to_head(url)
    crypto = Crypto(Fernet.generate_key())
    commit = Session.commit
    secret = 'secret-commit-error-value'

    def commit_then_raise(session):
        result = commit(session)
        if str(session.bind.url) == url:
            raise RuntimeError(secret)
        return result

    monkeypatch.setattr(Session, 'commit', commit_then_raise)
    out = io.StringIO()
    assert importer.run_import('amnezia', source, 'imported', db_url=url, crypto=crypto, out=out) == 1
    assert 'mode: UNKNOWN' in out.getvalue()
    assert 'result: UNKNOWN:COMMIT_OUTCOME_UNKNOWN' in out.getvalue()
    assert 'inspect the destination offline before retrying' in out.getvalue()
    assert secret not in out.getvalue()
    engine = make_engine(url)
    try:
        with make_session_factory(engine)() as session:
            assert len(session.scalars(select(Instance)).all()) == 1
            assert len(session.scalars(select(Peer)).all()) == 1
            assert session.scalars(select(Event)).all()
    finally:
        engine.dispose()
    before = database_snapshot(url)
    retry = io.StringIO()
    assert importer.run_import('amnezia', source, 'imported', db_url=url, crypto=crypto, out=retry) == 2
    assert 'DUPLICATE_INSTANCE' in retry.getvalue()
    assert database_snapshot(url) == before
