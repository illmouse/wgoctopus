from fastapi.testclient import TestClient
from test_smoke import BEARER, PW, build, csrf_of, login

from wgoctopus_orch import service, webauth
from wgoctopus_orch.models import ProvisionHandoff, ProvisionJob


def test_pending_handoff_rejects_fresh_api_and_ui_requests(tmp_path, crypto, monkeypatch):
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
        node = service.create_node(s, "guard", "192.0.2.1", "root", crypto=crypto)
        s.flush()
        node_id = node.id
        parent = ProvisionJob(node_id=node_id, state="failed", options={})
        s.add(parent)
        s.flush()
        parent_id = parent.id
        s.add(ProvisionHandoff(node_id=node_id, origin_job_id=parent_id,
                               bootstrap_user="root", status="pending"))
    with TestClient(app, follow_redirects=False) as client:
        monkeypatch.setattr(app.state.provision, "run_in_background", lambda job_id: None)
        assert login(client).status_code == 200
        page = client.get(f"/ui/nodes/{node_id}")
        assert f'<option value="{parent_id}"' not in page.text
        assert '<option value="" disabled' in page.text
        response = client.post(f"/v1/nodes/{node_id}/provision", headers=BEARER, json={})
        assert response.status_code == 409
        assert "unfinished handoff" in response.json()["detail"]["detail"]
        response = client.post(f"/ui/nodes/{node_id}/provision", headers=csrf_of(client), data={})
        assert "unfinished handoff" in response.text
        with sessions() as s:
            assert s.query(ProvisionJob).filter_by(node_id=node_id).count() == 1
        response = client.post(f"/v1/nodes/{node_id}/provision", headers=BEARER,
                               json={"retry_of_job_id": parent_id})
        assert response.status_code == 409, response.text
        with sessions() as s:
            assert s.query(ProvisionJob).filter_by(node_id=node_id).count() == 1
    engine.dispose()
