import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from test_smoke import BEARER, build

from wgoctopus_orch import service
from wgoctopus_orch.models import Peer, Probe, User


@pytest.mark.parametrize("system_present", [False, True])
def test_peer_lists_and_counts_hide_probes(tmp_path, crypto, monkeypatch, system_present):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as session:
        session.execute(delete(User).where(User.username == "system"))
        regular = User(username="regular", status="disabled")
        session.add(regular)
        session.flush()
        instance = service.create_instance(session, "wg0", 51820, "10.0.0.1/24", crypto=crypto)
        node = service.create_node(session, "hop", "192.0.2.1", "root", crypto=crypto)
        peers = [
            Peer(instance_id=instance.id, user_id=regular.id, name="regular",
                 public_key="regular", allowed_ip="10.0.0.2/32"),
            Peer(instance_id=instance.id, user_id=regular.id, name="probe",
                 public_key="probe", allowed_ip="10.0.0.3/32"),
            Peer(instance_id=instance.id, user_id=regular.id, name="legacy probe",
                 public_key="legacy", allowed_ip="10.0.0.4/32", owner="__probe__"),
        ]
        session.add_all(peers)
        session.flush()
        session.add(Probe(hop_id=node.id, runner_node_id=node.id, instance_id=instance.id,
                          peer_id=peers[1].id))
        if system_present:
            system = User(username="system", role="viewer", status="disabled", config_limit=0)
            session.add(system)
            session.flush()
            session.add(Peer(instance_id=instance.id, user_id=system.id, name="system peer",
                             public_key="system", allowed_ip="10.0.0.5/32"))
        instance_id, peer_id = instance.id, peers[0].id

    with TestClient(app) as client:
        if not system_present:
            with sessions.begin() as session:
                session.execute(delete(User).where(User.username == "system"))
            with sessions() as session:
                assert session.scalar(select(User).where(User.username == "system")) is None
        response = client.get(f"/v1/instances/{instance_id}/peers", headers=BEARER)
        assert response.status_code == 200, response.text
        assert [peer["id"] for peer in response.json()] == [peer_id]
        assert client.get(f"/v1/instances/{instance_id}", headers=BEARER).json()["peer_count"] == 1
        assert client.get("/v1/status", headers=BEARER).json()["peers"] == 1
        metrics = client.get("/metrics", headers=BEARER)
        assert metrics.status_code == 200
        assert "wgoctopus_peers{instance=\"wg0\"} 1" in metrics.text.splitlines()
        devices = client.get("/v1/devices", headers=BEARER).json()
        assert devices["total"] == 1
        assert [device["id"] for device in devices["items"]] == [peer_id]
        if not system_present:
            with sessions() as session:
                assert session.scalar(select(User).where(User.username == "system")) is None
    engine.dispose()
