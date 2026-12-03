import importlib.util
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select, text

from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Event, Setting, SettingHistory
from wgoctopus_orch.settings_registry import REGISTRY, StoredValue, build_settings
from wgoctopus_orch.settings_store import (
    HISTORY_KEEP,
    Locked,
    NotEditable,
    delete_value,
    load_all,
    set_value,
)


def test_round_trip_history_and_event(session):
    assert set_value(session, "failover_mode", "auto", "alice", env={}) == "auto"
    set_value(session, "failover_down_seconds", 45, "alice", source="bootstrap", env={})
    session.commit()
    stored = load_all(session)
    assert stored["failover_mode"] == StoredValue("auto", "db")
    assert stored["failover_down_seconds"] == StoredValue(45.0, "bootstrap")
    assert build_settings({}, stored).failover_mode == "auto"
    set_value(session, "failover_mode", "off", "bob", env={})
    event = session.scalars(select(Event).where(Event.kind == "settings.changed").order_by(Event.id.desc())).first()
    assert event.subject == "failover_mode"
    assert event.data == {"key": "failover_mode", "actor": "bob", "old": "auto", "new": "off"}
    last = session.scalars(select(SettingHistory).where(SettingHistory.key == "failover_mode")
                           .order_by(SettingHistory.id.desc())).first()
    assert (last.old_value, last.new_value, last.changed, last.actor) == ("auto", "off", True, "bob")
    assert delete_value(session, "failover_mode", "bob", env={}) is True
    assert delete_value(session, "failover_mode", "bob", env={}) is False
    session.commit()
    assert "failover_mode" not in load_all(session)
    reset = session.scalars(select(Event).where(Event.kind == "settings.changed").order_by(Event.id.desc())).first()
    assert reset.data == {"key": "failover_mode", "actor": "bob", "old": "off", "new": None}


def test_validation_locked_and_class_a(session):
    with pytest.raises(ValueError, match="must be off, confirm, or auto"):
        set_value(session, "failover_mode", "bogus", "a", env={})
    with pytest.raises(ValueError, match="between 1 and 86400"):
        set_value(session, "failover_down_seconds", 0, "a", env={})
    with pytest.raises(ValueError, match="unknown setting"):
        set_value(session, "nope", 1, "a", env={})
    with pytest.raises(ValueError):
        set_value(session, "failover_mode", None, "a", env={})
    with pytest.raises(Locked) as locked:
        set_value(session, "failover_mode", "off", "a", env={"WGOCTOPUS_FAILOVER_MODE": "auto"})
    assert locked.value.source == "env"
    with pytest.raises(Locked):
        delete_value(session, "failover_mode", "a", env={"WGOCTOPUS_FAILOVER_MODE": ""})
    with pytest.raises(Locked):
        set_value(session, "telegram_token", "x", "a", env={"WGOCTOPUS_TELEGRAM_TOKEN_FILE": "/f"})
    for key in ("database_url", "bootstrap_file", "master_key"):
        with pytest.raises(NotEditable):
            set_value(session, key, "x", "a", env={})
        with pytest.raises(NotEditable):
            delete_value(session, REGISTRY[key], "a", env={})
    assert session.scalars(select(Setting)).all() == []
    assert session.scalars(select(Event).where(Event.kind == "settings.changed")).all() == []


def test_secret_encrypted_and_never_leaked(session):
    crypto = Crypto(Fernet.generate_key())
    plain = "tg-super-secret-token"
    set_value(session, "telegram_token", plain, "alice", crypto=crypto, env={})
    set_value(session, "telegram_token", plain + "2", "alice", crypto=crypto, env={})
    session.commit()
    row = session.get(Setting, "telegram_token")
    assert row.encrypted and set(row.value) == {"enc"} and "tg-super" not in str(row.value)
    assert crypto.decrypt(row.value["enc"]) == plain + "2"
    assert load_all(session) == {}  # no crypto: secret rows are skipped
    assert load_all(session, crypto)["telegram_token"].value == plain + "2"
    assert build_settings({}, load_all(session, crypto)).telegram_token == plain + "2"
    histories = session.scalars(select(SettingHistory)).all()
    assert len(histories) == 2 and all(h.old_value is None and h.new_value is None and h.changed for h in histories)
    events = session.scalars(select(Event).where(Event.kind == "settings.changed")).all()
    assert [e.data for e in events] == [{"key": "telegram_token", "changed": True}] * 2
    dump = repr([(h.old_value, h.new_value, h.actor) for h in histories]) + repr([(e.data, e.subject) for e in events])
    assert "tg-super" not in dump
    with pytest.raises(ValueError, match="Crypto is required"):
        set_value(session, "telegram_token", "x", "a", env={})
    with pytest.raises(ValueError, match="must not be empty"):
        set_value(session, "telegram_token", "", "a", crypto=crypto, env={})
    assert delete_value(session, "telegram_token", "alice", env={})
    assert session.get(Setting, "telegram_token") is None


def test_history_trimmed_to_500_per_key(session):
    for index in range(HISTORY_KEEP + 7):
        set_value(session, "failover_eval_interval", 1 + index % 3000, "a", env={})
    set_value(session, "failover_cooldown_seconds", 5, "a", env={})
    session.commit()
    rows = session.scalars(select(SettingHistory).where(SettingHistory.key == "failover_eval_interval")
                           .order_by(SettingHistory.id)).all()
    assert len(rows) == HISTORY_KEEP
    assert rows[-1].new_value == 1 + (HISTORY_KEEP + 6) % 3000
    assert len(session.scalars(select(SettingHistory).where(SettingHistory.key == "failover_cooldown_seconds")).all()) == 1


# ---------------------------------------------------------------- migration

def _load_migration():
    path = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0023_settings.py"
    spec = importlib.util.spec_from_file_location("m0023", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _alembic_to(url, target, direction="upgrade"):
    from alembic import command
    from alembic.config import Config
    here = Path(__file__).resolve().parents[1]
    config = Config(str(here / "alembic.ini"))
    config.set_main_option("script_location", str(here / "migrations"))
    config.set_main_option("sqlalchemy.url", url)
    getattr(command, direction)(config, target)


def test_migration_moves_failover_row_and_downgrade_restores(tmp_path):
    url = f"sqlite:///{tmp_path / 'm.db'}"
    _alembic_to(url, "0022_crypto_keys")
    engine = make_engine(url)
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO failover_settings VALUES (1, 'auto', 80, 700, 30, 5)"))
    _alembic_to(url, "head")
    with engine.connect() as connection:
        tables = {row[0] for row in connection.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}
        assert {"settings", "settings_history"} <= tables and "failover_settings" not in tables
    with make_session_factory(engine)() as db:
        rows = {r.key: r for r in db.scalars(select(Setting))}
        assert {k: r.value for k, r in rows.items()} == {
            "failover_mode": "auto", "failover_down_seconds": 80.0, "failover_proposal_ttl_seconds": 700.0,
            "failover_cooldown_seconds": 30.0, "failover_eval_interval": 5.0}
        assert all(r.source == "db" and not r.encrypted for r in rows.values())
        set_value(db, "failover_mode", "off", "t", env={})
        db.commit()
    _alembic_to(url, "0022_crypto_keys", "downgrade")
    with engine.connect() as connection:
        assert tuple(connection.execute(text("SELECT * FROM failover_settings")).one()) == (1, "off", 80.0, 700.0, 30.0, 5.0)
        tables = {row[0] for row in connection.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}
        assert not {"settings", "settings_history"} & tables
    _alembic_to(url, "head")  # round trip again
    engine.dispose()


def test_migration_without_failover_row(tmp_path):
    url = f"sqlite:///{tmp_path / 'm.db'}"
    _alembic_to(url, "head")
    engine = make_engine(url)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM settings")).scalar_one() == 0
        assert "failover_settings" not in {r[0] for r in connection.execute(text("SELECT name FROM sqlite_master"))}
    _alembic_to(url, "0022_crypto_keys", "downgrade")
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM failover_settings")).scalar_one() == 0
    engine.dispose()
    assert _load_migration()._decode('"x"') == "x" and _load_migration()._decode("bare") == "bare"
    assert _load_migration()._decode(3) == 3
