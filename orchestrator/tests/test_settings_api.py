import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from test_api_web_auth import BEARER, PW, build, login

from wgoctopus_orch import webauth
from wgoctopus_orch.models import Event, Setting, SettingHistory


@pytest.fixture
def web(tmp_path, crypto, monkeypatch):
    for name in ("WGOCTOPUS_RECONCILE_INTERVAL", "WGOCTOPUS_FAILOVER_MODE", "WGOCTOPUS_TELEGRAM_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
        webauth.create_account(s, "ops", PW, "operator")
    with TestClient(app, follow_redirects=False) as client:
        yield client, sessions, monkeypatch
    engine.dispose()


def by_key(client):
    return {i["key"]: i for i in client.get("/v1/settings", headers=BEARER).json()}


def test_list_has_metadata_and_hides_secrets(web):
    client, _sessions, _mp = web
    assert client.put("/v1/settings/telegram_token", json={"value": "tg-SECRET-123"}, headers=BEARER).status_code == 200
    r = client.get("/v1/settings", headers=BEARER)
    assert "tg-SECRET-123" not in r.text
    items = by_key(client)
    tg = items["telegram_token"]
    assert tg["secret"] is True and tg["set"] is True and "value" not in tg and tg["source"] == "db"
    assert items["failover_mode"]["value"] == "confirm" and items["failover_mode"]["source"] == "default"
    assert items["reconcile_interval"]["restart_required"] is False
    assert items["api_port"]["locked"] is True and items["api_port"]["editable"] is False
    assert client.get("/v1/settings/failover_mode", headers=BEARER).json()["group"] == "failover"
    assert client.get("/v1/settings/nope", headers=BEARER).status_code == 404


def test_put_and_delete_apply_live_with_history(web):
    client, sessions, _mp = web
    r = client.put("/v1/settings/failover_mode", json={"value": "off"}, headers=BEARER)
    assert r.status_code == 200 and r.json()["value"] == "off" and r.json()["source"] == "db"
    r = client.delete("/v1/settings/failover_mode", headers=BEARER)
    assert r.json()["value"] == "confirm" and r.json()["source"] == "default"
    with sessions() as s:
        assert s.get(Setting, "failover_mode") is None
        assert len(s.scalars(select(SettingHistory).where(SettingHistory.key == "failover_mode")).all()) == 2
        events = s.scalars(select(Event).where(Event.kind == "settings.changed")).all()
        assert events and all("off" not in str(e.data) for e in events)


def test_env_locked_returns_409_and_shows_shadowed_db_value(web):
    client, _sessions, mp = web
    assert client.put("/v1/settings/failover_mode", json={"value": "off"}, headers=BEARER).status_code == 200
    mp.setenv("WGOCTOPUS_FAILOVER_MODE", "auto")
    client.app.state.settings.reload()
    r = client.put("/v1/settings/failover_mode", json={"value": "confirm"}, headers=BEARER)
    assert r.status_code == 409 and r.json()["detail"]["error"] == "locked_by_env"
    assert client.delete("/v1/settings/failover_mode", headers=BEARER).status_code == 409
    item = by_key(client)["failover_mode"]
    assert item["locked"] and item["source"] == "env" and item["value"] == "auto" and item["db_value_shadowed"] is True


def test_unknown_class_a_and_invalid_are_422(web):
    client, _s, _mp = web
    for key, value in (("nope", "x"), ("api_port", 9), ("failover_mode", "bogus"), ("failover_down_seconds", 0),
                       ("failover_mode", None), ("failover_mode", {"a": 1})):
        r = client.put(f"/v1/settings/{key}", json={"value": value}, headers=BEARER)
        assert r.status_code == 422, (key, value, r.text)
    assert client.delete("/v1/settings/api_port", headers=BEARER).status_code == 422


def test_cannot_disable_web_without_any_api_access(web):
    client, _sessions, _mp = web
    # an env token exists: allowed through the API, and reverting restores the default
    assert client.put("/v1/settings/web_enabled", json={"value": False}, headers=BEARER).status_code == 200
    client.app.state.settings.reload()
    # now ask the guard directly for the no-access case
    from wgoctopus_orch import settings_api
    with pytest.raises(settings_api.SettingError) as exc:
        settings_api.write(client.app.state.settings, "web_enabled", False, "t", lambda: False)
    assert exc.value.code == "would_lock_out" and exc.value.status == 409
    settings_api.write(client.app.state.settings, "web_enabled", True, "t", lambda: False)  # enabling is always fine


def test_ui_page_renders_and_edit_requires_csrf(web):
    client, _s, _mp = web
    assert login(client).status_code == 200
    csrf = client.get("/auth/me").json()["csrf_token"]
    client.put("/v1/settings/telegram_token", json={"value": "tg-SECRET-123"}, headers=BEARER)
    page = client.get("/ui/settings")
    assert page.status_code == 200 and "failover_mode" in page.text and "tg-SECRET-123" not in page.text
    assert "••••• (set)" in page.text and "/ui/settings" in page.text
    assert 'id="settings-bar"' in page.text and 'action="/ui/settings-all"' in page.text
    assert client.post("/ui/settings/failover_mode", data={"value": "off"}).status_code == 403
    r = client.post("/ui/settings/failover_mode", data={"value": "off", "_csrf": csrf})
    assert r.status_code == 303
    assert by_key(client)["failover_mode"]["value"] == "off"
    r = client.post("/ui/settings/failover_mode", data={"action": "revert", "_csrf": csrf})
    assert r.status_code == 303 and by_key(client)["failover_mode"]["source"] == "default"
    bad = client.post("/ui/settings/failover_mode", data={"value": "bogus", "_csrf": csrf})
    assert bad.status_code == 422
    # page-wide revert: queued via revert.<key>, applied on save; the field value is ignored
    client.post("/ui/settings/failover_mode", data={"value": "off", "_csrf": csrf})
    assert 'name="revert.failover_mode"' in client.get("/ui/settings").text
    r = client.post("/ui/settings-all", data={"revert.failover_mode": "1", "v.failover_mode": "off", "_csrf": csrf})
    assert r.status_code == 303 and by_key(client)["failover_mode"]["source"] == "default"


def test_settings_are_admin_only(web):
    client, _s, _mp = web
    assert client.get("/v1/settings").status_code in (401, 403)
    assert login(client, "ops").status_code == 200
    token = client.get("/auth/me").json()["csrf_token"]
    assert client.get("/v1/settings", headers={"X-CSRF-Token": token}).status_code == 403
    assert client.get("/ui/settings").status_code == 403
    assert client.post("/ui/settings/failover_mode", data={"value": "off", "_csrf": token}).status_code in (401, 403)


def test_every_setting_has_help_and_allowed_values_and_removed_keys_are_gone(web):
    from wgoctopus_orch.i18n.en import STRINGS
    from wgoctopus_orch.settings_registry import SPECS
    assert [s.key for s in SPECS if f"settings.help.{s.key}" not in STRINGS] == []
    client, _s, _mp = web
    assert login(client).status_code == 200
    keys = by_key(client)
    assert "telegram_allowed_user_ids" not in keys and "client_endpoint_host" not in keys
    assert keys["alert_kinds"]["choices"] and keys["transport"]["choices"] == ["ssh", "direct"]
    page = client.get("/ui/settings").text
    assert 'class="info-tip"' in page and "Allowed:" in page and 'type="checkbox" name="v.alert_kinds" value="node.drift"' in page and 'title="' + "Id of" not in page


def test_alert_kinds_checkboxes_event_description_and_agent_image_default(web):
    client, _s, _mp = web
    assert login(client).status_code == 200
    csrf = client.get("/auth/me").json()["csrf_token"]
    r = client.post("/ui/settings/alert_kinds", content=f"value=node.drift&value=probe.down&_csrf={csrf}",
                    headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 303 and by_key(client)["alert_kinds"]["value"] == ["node.drift", "probe.down"]
    client.put("/v1/settings/failover_eval_interval", json={"value": 20}, headers=BEARER)
    page = client.get("/ui/").text
    assert "Setting failover_eval_interval was changed" in page and "Unrecognized event (settings.changed)" not in page
    assert "wgoctopus-agent" in client.get("/ui/agent-images").text


def test_group_save_posts_only_changed_fields_and_shows_field_errors(web):
    client, _s, _mp = web
    assert login(client).status_code == 200
    csrf = client.get("/auth/me").json()["csrf_token"]
    hdr = {"content-type": "application/x-www-form-urlencoded"}
    group = by_key(client)["failover_mode"]["group"]
    cur = by_key(client)["failover_mode"]["value"]
    r = client.post(f"/ui/settings-group/{group}", content=f"v.failover_mode={cur}&_csrf={csrf}", headers=hdr)
    assert r.status_code == 303 and by_key(client)["failover_mode"]["source"] == "default"  # unchanged: not stored
    new = "confirm" if cur != "confirm" else "off"
    r = client.post(f"/ui/settings-group/{group}", content=f"v.failover_mode={new}&_csrf={csrf}", headers=hdr)
    assert r.status_code == 303 and by_key(client)["failover_mode"]["value"] == new
    bad = client.post(f"/ui/settings-group/{group}", content=f"v.failover_mode=bogus&_csrf={csrf}", headers=hdr)
    assert bad.status_code == 422 and "Invalid value" in bad.text
    assert client.post(f"/ui/settings-group/{group}", content="v.failover_mode=off", headers=hdr).status_code == 403


def test_settings_all_saves_every_group_or_nothing(web):
    client, _s, _mp = web
    assert login(client).status_code == 200
    csrf = client.get("/auth/me").json()["csrf_token"]
    hdr = {"content-type": "application/x-www-form-urlencoded"}
    keys = by_key(client)
    k1, k2 = "failover_mode", "alert_max_per_minute"
    assert keys[k1]["group"] != keys[k2]["group"] and keys[k2]["source"] == "default"
    new1 = "off" if keys[k1]["value"] != "off" else "confirm"
    new2 = keys[k2]["value"] + 1
    bad = client.post("/ui/settings-all", content=f"v.{k1}={new1}&v.{k2}=notanumber&_csrf={csrf}", headers=hdr)
    assert bad.status_code == 422 and 'value="notanumber"' in bad.text and "Invalid value" in bad.text
    assert by_key(client)[k1]["source"] == "default" and by_key(client)[k2]["source"] == "default"
    ok = client.post("/ui/settings-all", content=f"v.{k1}={new1}&v.{k2}={new2}&_csrf={csrf}", headers=hdr)
    assert ok.status_code == 303
    after = by_key(client)
    assert after[k1]["value"] == new1 and after[k2]["value"] == new2
    assert client.post("/ui/settings-all", content=f"v.{k1}=off", headers=hdr).status_code == 403
