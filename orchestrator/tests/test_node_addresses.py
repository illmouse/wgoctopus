from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from test_api_web_auth import BEARER, login, web  # noqa: F401

NODE = {"name": "n1", "ssh_host": "h", "ssh_user": "root"}


def test_0027_up_down_keeps_data(tmp_path):
    url = f"sqlite:///{tmp_path / 'm.db'}"
    here = Path(__file__).resolve().parents[1]
    cfg = Config(str(here / "alembic.ini"))
    cfg.set_main_option("script_location", str(here / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "0026_drop_telegram_allowlist")
    eng = sa.create_engine(url)
    with eng.begin() as c:
        c.exec_driver_sql("INSERT INTO nodes (id,name,agent_token_enc,ssh_host,ssh_port,ssh_user,mgmt_mode,agent_port,enabled,created_at,kind,protected,pinned) "
                          "VALUES (1,'n','x','h',22,'root','ssh',9000,1,'2026-01-01','node',0,0)")
        c.exec_driver_sql("INSERT INTO node_revisions (node_id,desired_revision,updated_at) VALUES (1,4,'2026-01-01')")
    eng.dispose()
    command.upgrade(cfg, "0027_node_addresses")
    with sa.create_engine(url).begin() as c:
        c.exec_driver_sql("INSERT INTO node_addresses (node_id,address,created_at) VALUES (1,'203.0.113.5','2026-01-01')")
        assert c.exec_driver_sql("SELECT mode,state,source FROM node_addresses").one() == ("static", "unknown", "manual")
    command.downgrade(cfg, "0026_drop_telegram_allowlist")
    with sa.create_engine(url).connect() as c:
        assert c.exec_driver_sql("SELECT desired_revision FROM node_revisions").scalar() == 4
        assert c.exec_driver_sql("SELECT count(*) FROM nodes").scalar() == 1
        assert "node_addresses" not in sa.inspect(c).get_table_names()


def test_address_crud_and_snat_validation(web):  # noqa: F811
    client, _ = web
    nid = client.post("/v1/nodes", headers=BEARER, json=NODE).json()["id"]
    base = f"/v1/nodes/{nid}/addresses"
    # no addresses registered: free-form snat_ip still allowed
    assert client.patch(f"/v1/nodes/{nid}", headers=BEARER, json={"snat_ip": "198.51.100.1"}).status_code == 200
    for bad in ("nope", "127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "fe80::1"):
        assert client.post(base, headers=BEARER, json={"address": bad}).status_code == 422, bad
    r = client.post(base, headers=BEARER, json={"address": "203.0.113.5", "prefix_len": 24, "interface": "eth0"})
    assert r.status_code == 201 and r.json()["mode"] == "static" and r.json()["source"] == "manual"
    aid = r.json()["id"]
    assert client.post(base, headers=BEARER, json={"address": "203.0.113.5"}).status_code == 409
    assert client.post(base, headers=BEARER, json={"address": "2001:db8::5"}).status_code == 201
    assert client.patch(f"{base}/{aid}", headers=BEARER, json={"mode": "dynamic", "gateway": "203.0.113.1"}).json()["mode"] == "dynamic"
    assert len(client.get(base, headers=BEARER).json()) == 2
    # snat_ip must now be registered
    assert client.patch(f"/v1/nodes/{nid}", headers=BEARER, json={"snat_ip": "198.51.100.2"}).status_code == 422
    assert client.patch(f"/v1/nodes/{nid}", headers=BEARER, json={"snat_ip": "203.0.113.5"}).status_code == 200
    assert client.delete(f"{base}/{aid}", headers=BEARER).status_code == 409
    client.patch(f"/v1/nodes/{nid}", headers=BEARER, json={"snat_ip": None})
    assert client.delete(f"{base}/{aid}", headers=BEARER).status_code == 204
    assert client.delete(f"{base}/{aid}", headers=BEARER).status_code == 404
    assert client.get(base).status_code == 401


def test_node_create_with_addresses_and_instance_snat(web):  # noqa: F811
    client, _ = web
    r = client.post("/v1/nodes", headers=BEARER, json={**NODE,
                                                       "addresses": [{"address": "203.0.113.5"}, {"address": "203.0.113.6"}]})
    assert r.status_code == 201 and [a["address"] for a in r.json()["addresses"]] == ["203.0.113.5", "203.0.113.6"]
    nid = r.json()["id"]
    assert client.post("/v1/nodes", headers=BEARER, json={**NODE, "name": "n2", "snat_ip": "1.1.1.1",
                                                          "addresses": [{"address": "203.0.113.5"}]}).status_code == 422
    inst = client.post("/v1/instances", headers=BEARER, json={"name": "i1", "listen_port": 51820, "address": "10.9.0.1/24"}).json()["id"]
    assert client.put(f"/v1/instances/{inst}/placements/{nid}", headers=BEARER, json={"role": "active"}).status_code in (200, 201)
    assert client.patch(f"/v1/instances/{inst}", headers=BEARER, json={"snat_ip": "9.9.9.9"}).status_code == 422
    assert client.patch(f"/v1/instances/{inst}", headers=BEARER, json={"snat_ip": "203.0.113.6"}).status_code == 200
    aid = next(a["id"] for a in client.get(f"/v1/nodes/{nid}/addresses", headers=BEARER).json() if a["address"] == "203.0.113.6")
    assert client.delete(f"/v1/nodes/{nid}/addresses/{aid}", headers=BEARER).status_code == 409


def test_node_page_renders_addresses_section(web):  # noqa: F811
    client, _ = web
    nid = client.post("/v1/nodes", headers=BEARER, json={**NODE, "addresses": [{"address": "203.0.113.5", "prefix_len": 24}]}).json()["id"]
    login(client)
    page = client.get(f"/ui/nodes/{nid}")
    assert page.status_code == 200 and "IP addresses" in page.text and "203.0.113.5/24" in page.text
    assert "auto (MASQUERADE)" in page.text
