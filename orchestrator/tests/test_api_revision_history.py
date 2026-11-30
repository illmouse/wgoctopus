def test_revision_api_restore_pins_and_unpin(api):
    client, _, _, _ = api
    node = client.post(
        "/v1/nodes",
        json={"name": "history-node", "ssh_host": "127.0.0.1", "ssh_user": "root"},
    ).json()
    instance = client.post(
        "/v1/instances",
        json={"name": "history-wg", "listen_port": 51820, "address": "10.20.0.1/24"},
    ).json()
    assert client.put(
        f"/v1/instances/{instance['id']}/placements/{node['id']}",
        json={"role": "active"},
    ).status_code == 200
    before = client.get(f"/v1/nodes/{node['id']}/revisions").json()
    old_revision = before[0]["revision"]
    created = client.post(
        f"/v1/instances/{instance['id']}/peers", json={"name": "phone"}
    )
    assert created.status_code == 201
    after = client.get(f"/v1/nodes/{node['id']}/revisions").json()
    latest = after[0]["revision"]
    assert latest > old_revision
    diff = client.get(
        f"/v1/nodes/{node['id']}/revisions/diff",
        params={"before": old_revision, "after": latest},
    )
    assert diff.status_code == 200
    body = diff.json()
    assert any(change["path"].endswith("preshared_key")
               and change["after"] == "[REDACTED]" for change in body["changes"])
    detail = client.get(f"/v1/nodes/{node['id']}/revisions/{latest}").json()
    assert detail["revision"] == latest
    assert detail["state"]["interfaces"][0]["peers"][0]["preshared_key"] == "[REDACTED]"

    restored = client.post(
        f"/v1/nodes/{node['id']}/revisions/{old_revision}/restore"
    )
    assert restored.status_code == 200
    assert restored.json()["revision"] > latest
    assert client.get(f"/v1/nodes/{node['id']}").json()["pinned"] is True
    blocked_revision = restored.json()["revision"]
    client.post(f"/v1/instances/{instance['id']}/peers", json={"name": "staged"})
    revisions = client.get(f"/v1/nodes/{node['id']}/revisions").json()
    assert revisions[0]["revision"] == blocked_revision
    assert client.post(f"/v1/nodes/{node['id']}/unpin").json()["pinned"] is False
    assert client.get(f"/v1/nodes/{node['id']}").json()["pinned"] is False
