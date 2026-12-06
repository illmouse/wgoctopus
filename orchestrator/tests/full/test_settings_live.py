import asyncio
import threading

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select

from wgoctopus_orch import service
from wgoctopus_orch.api import create_app
from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.db import make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.health import HealthChecker
from wgoctopus_orch.models import Event, Setting, SettingHistory
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.settings_live import LiveSettings
from wgoctopus_orch.settings_registry import REGISTRY
from wgoctopus_orch.settings_store import Locked, NotEditable


@pytest.fixture
def db(tmp_path):
    url = f"sqlite:///{tmp_path / 'live.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    yield make_session_factory(engine)
    engine.dispose()


@pytest.fixture
def crypto():
    return Crypto(Fernet.generate_key())


def live(db, crypto, env=None):
    settings = LiveSettings(env if env is not None else {})
    settings.attach_db(db, crypto)
    return settings


def test_before_attach_serves_env_and_default(db, crypto):
    settings = LiveSettings({"WGOCTOPUS_FAILOVER_MODE": "auto"})
    assert settings.failover_mode == "auto" and settings.reconcile_interval == 30
    assert settings.get("failover_mode").source == "env" and settings.get("reconcile_interval").source == "default"
    assert not settings.attached
    with pytest.raises(RuntimeError):
        settings.write("health_interval", 5, "t")
    with pytest.raises(AttributeError):
        _ = settings.no_such_setting
    assert getattr(settings, "no_such_setting", 7) == 7
    assert settings.oidc_enabled is False and settings.telegram_buttons_enabled is False


def test_precedence_matrix_per_group(db, crypto):
    cases = {  # key: (env name, env value, db value, default)
        "failover_mode": ("WGOCTOPUS_FAILOVER_MODE", "off", "auto", "confirm"),
        "reconcile_interval": ("WGOCTOPUS_RECONCILE_INTERVAL", "7", 9, 30),
        "metrics_public": ("WGOCTOPUS_METRICS_PUBLIC", "true", True, False),
        "stats_retention_days": ("WGOCTOPUS_STATS_RETENTION_DAYS", "5", 6, 30),
        "client_endpoint_host": ("WGOCTOPUS_CLIENT_ENDPOINT_HOST", "e.example", "d.example", None),
        "health_fail_threshold": ("WGOCTOPUS_HEALTH_FAIL_THRESHOLD", "8", 4, 3),
    }
    for key, (env_name, env_value, db_value, default) in cases.items():
        plain = live(db, crypto)
        assert (getattr(plain, key), plain.get(key).source) == (default, "default")
        plain.write(key, db_value, "t")
        assert getattr(plain, key) == REGISTRY[key].parse(str(db_value).lower() if isinstance(db_value, bool) else str(db_value))
        assert plain.get(key).source == "db" and not plain.get(key).locked
        locked = live(db, crypto, {env_name: env_value})  # env wins over the stored row
        assert locked.get(key).source == "env" and locked.get(key).locked
        assert getattr(locked, key) == REGISTRY[key].parse(env_value)
        with pytest.raises(Locked):
            locked.write(key, db_value, "t")
        with pytest.raises(Locked):
            locked.delete(key, "t")
        assert plain.delete(key, "t") is True and plain.delete(key, "t") is False
        assert (getattr(plain, key), plain.get(key).source) == (default, "default")


def test_class_a_rejected_and_validation(db, crypto):
    settings = live(db, crypto)
    for key in ("database_url", "bootstrap_file", "master_key"):
        with pytest.raises(NotEditable):
            settings.write(key, "x", "t")
    with pytest.raises(ValueError, match="between 1 and 86400"):
        settings.write("failover_down_seconds", 0, "t")
    assert settings.get("database_url").locked and settings.get("database_url").source == "default"


def test_cross_key_failure_rolls_back_write(db, crypto):
    settings = live(db, crypto)
    with pytest.raises(ValueError, match="requires Telegram token"):
        settings.write("alerts_enabled", "true", "t")
    assert settings.get("alerts_enabled").source == "default"
    with db() as session:
        assert session.scalars(select(Setting)).all() == []
        assert session.scalars(select(Event).where(Event.kind == "settings.changed")).all() == []


def test_file_secret_reread_on_every_rebuild(db, crypto, tmp_path):
    path = tmp_path / "token"
    path.write_text("first\n")
    settings = live(db, crypto, {"WGOCTOPUS_TELEGRAM_TOKEN_FILE": str(path)})
    assert settings.telegram_token == "first" and settings.get("telegram_token").locked
    path.write_text("second\n")
    assert settings.telegram_token == "first"  # reads never touch the file
    settings.write("health_interval", 5, "t")
    assert settings.telegram_token == "second"
    path.write_text("third")
    settings.reload()
    assert settings.telegram_token == "third"


def test_attach_loads_rows_and_secret_state(db, crypto):
    first = live(db, crypto)
    first.write("telegram_token", "tok-123", "t")
    first.write("failover_mode", "off", "t")
    second = LiveSettings({})
    assert second.failover_mode == "confirm"  # before attach: defaults
    second.attach_db(db, crypto)
    assert second.failover_mode == "off" and second.telegram_token == "tok-123"
    view = second.view()
    assert view["telegram_token"] == {"source": "db", "locked": False, "restart_required": True, "set": True}
    assert view["failover_mode"]["value"] == "off"
    assert "tok-123" not in repr(second.describe()) and "tok-123" not in repr(view)


def test_attach_with_unbuildable_rows_falls_back(db, crypto, caplog):
    with db.begin() as session:
        session.add(Setting(key="alerts_enabled", value="true", encrypted=False, source="db",
                            updated_by="x"))
    settings = LiveSettings({})
    settings.attach_db(db, crypto)
    assert settings.alerts_enabled is False and "Stored settings rejected" in caplog.text


def test_consumers_see_writes_without_restart(db, crypto):
    settings = live(db, crypto)
    reconciler = Reconciler(db, lambda _node: None, settings)
    health = HealthChecker(db, None, settings)
    assert reconciler.settings.reconcile_interval == 30 and health.settings.health_interval == 15
    settings.write("reconcile_interval", 3, "t")
    settings.write("health_interval", 2, "t")
    assert reconciler.settings.reconcile_interval == 3 and health.settings.health_interval == 2
    assert settings.snapshot().health_interval == 2


def test_events_carry_no_values_and_secrets_do_not_leak(db, crypto):
    settings = live(db, crypto)
    settings.write("failover_mode", "off", "alice")
    settings.write("failover_mode", "auto", "alice")
    settings.write("telegram_token", "super-secret-tg", "alice")
    settings.delete("failover_mode", "bob")
    with db() as session:
        events = session.scalars(select(Event).where(Event.kind == "settings.changed")).all()
        assert [e.data for e in events] == [
            {"key": "failover_mode", "actor": "alice"}, {"key": "failover_mode", "actor": "alice"},
            {"key": "telegram_token", "actor": "alice", "changed": True}, {"key": "failover_mode", "actor": "bob"}]
        assert not any({"old", "new", "value"} & set(e.data) for e in events)
        history = session.scalars(select(SettingHistory).where(SettingHistory.key == "failover_mode")).all()
        assert [(h.old_value, h.new_value) for h in history] == [(None, "off"), ("off", "auto"), ("auto", None)]
        dump = repr([(e.data, e.subject) for e in events]) + repr(
            [(h.old_value, h.new_value) for h in session.scalars(select(SettingHistory))])
        assert "super-secret" not in dump


@pytest.mark.slow
def test_concurrent_reads_while_writing(db, crypto):
    settings = live(db, crypto)
    errors, stop = [], threading.Event()

    def reader():
        while not stop.is_set():
            try:
                snap = settings.snapshot()
                assert snap.failover_mode in ("confirm", "off", "auto") and snap.failover_down_seconds in (120, 100)
                assert settings.get("failover_mode").value in ("confirm", "off", "auto")
                settings.view()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

    threads = [threading.Thread(target=reader) for _ in range(4)]
    for thread in threads:
        thread.start()
    try:
        settings.write("failover_down_seconds", 100, "t")
        for index in range(15):
            settings.write("failover_mode", ("off", "auto")[index % 2], "t")
    finally:
        stop.set()
        for thread in threads:
            thread.join()
    assert errors == []


def test_revision_keep_accessor(monkeypatch):
    monkeypatch.delenv("WGOCTOPUS_REVISION_HISTORY_KEEP", raising=False)
    assert service.revision_keep() == 50
    monkeypatch.setenv("WGOCTOPUS_REVISION_HISTORY_KEEP", "4")
    assert service.revision_keep() == 4
    service.set_revision_keep_source(lambda: 9)
    try:
        assert service.revision_keep() == 9
    finally:
        service.set_revision_keep_source(None)
    assert service.revision_keep() == 4


class IdleReconciler:
    def __init__(self):
        self._kick = asyncio.Event()

    def kick(self, *_args, **_kwargs):
        pass

    def status(self):
        return {}

    def scrapes(self):
        return {}

    async def run(self, stop):
        await stop.wait()


@pytest.fixture
def app_client(tmp_path, crypto, monkeypatch):
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "live-token")
    monkeypatch.delenv("WGOCTOPUS_METRICS_PUBLIC", raising=False)
    monkeypatch.delenv("WGOCTOPUS_REVISION_HISTORY_KEEP", raising=False)
    url = f"sqlite:///{tmp_path / 'app.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    app = create_app(session_factory=sessions, reconciler=IdleReconciler(), crypto=crypto, migrate=False)
    with TestClient(app) as client:
        yield client, app.state.settings
    engine.dispose()


def test_metrics_public_toggled_in_database_without_restart(app_client):
    client, settings = app_client
    assert settings.attached
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer live-token"}).status_code == 200
    settings.write("metrics_public", True, "t")
    assert client.get("/metrics").status_code == 200
    settings.delete("metrics_public", "t")
    assert client.get("/metrics").status_code == 401


def test_lifespan_installs_revision_keep_and_failover_view(app_client):
    client, settings = app_client
    assert service.revision_keep() == 50
    settings.write("revision_history_keep", 7, "t")
    assert service.revision_keep() == 7
    client.headers["Authorization"] = "Bearer live-token"
    settings.write("failover_mode", "off", "t")
    assert client.get("/v1/failover").json()["mode"] == "off"
    assert "source" not in client.get("/v1/failover").json()
    view = client.app.state.failover_settings_view()
    assert view["source"] == {"mode": "db", "down_seconds": "default", "proposal_ttl_seconds": "default",
                              "cooldown_seconds": "default", "eval_interval": "default"}
    assert view["locked"]["mode"] is False and view["enabled"] is False


def test_revision_keep_source_is_cleared_after_app_shutdown(tmp_path, crypto, monkeypatch):
    monkeypatch.setenv("WGOCTOPUS_API_TOKEN", "live-token")
    monkeypatch.delenv("WGOCTOPUS_REVISION_HISTORY_KEEP", raising=False)
    url = f"sqlite:///{tmp_path / 'down.db'}"
    upgrade_to_head(url)
    engine = make_engine(url)
    sessions = make_session_factory(engine)
    app = create_app(session_factory=sessions, reconciler=IdleReconciler(), crypto=crypto, migrate=False)
    with TestClient(app):
        app.state.settings.write("revision_history_keep", 3, "t")
        assert service.revision_keep() == 3
    assert service.revision_keep() == 50
    engine.dispose()


def test_attach_tolerates_unavailable_database(db, crypto, caplog):
    def broken():
        raise RuntimeError("db unavailable")

    settings = LiveSettings({"WGOCTOPUS_FAILOVER_MODE": "auto"})
    settings.attach_db(broken, crypto)
    assert not settings.attached and settings.failover_mode == "auto"
    assert "Settings database unavailable" in caplog.text
