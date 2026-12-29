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
    assert 'result: FAILED:APPLY_FAILED:RuntimeError' in out.getvalue()
    assert database_snapshot(url) == before
