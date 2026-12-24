import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Node, ProvisionJob
from wgoctopus_orch.provision import ProvisionError, ProvisionRunner


def test_retry_lineage_is_explicit_and_validated(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        nodes = [Node(name=name, ssh_host="host", ssh_user="root", mgmt_mode="push",
                      agent_token_enc=crypto.encrypt("token")) for name in ("one", "two")]
        s.add_all(nodes)
        s.flush()
        node_id, other_id = (node.id for node in nodes)
        legacy = ProvisionJob(node_id=node_id, state="failed", options={})
        foreign = ProvisionJob(node_id=other_id, state="failed", options={})
        success = ProvisionJob(node_id=node_id, state="succeeded", options={})
        s.add_all([legacy, foreign, success])
        s.flush()
        legacy_id, foreign_id, success_id = legacy.id, foreign.id, success.id

    runner = ProvisionRunner(factory, crypto, crypto, steps=[])
    assert runner.job_view(legacy_id)["run_kind"] is None
    for invalid_id in (foreign_id, success_id, 999999):
        with pytest.raises(ProvisionError):
            runner.create_job(node_id, retry_of_job_id=invalid_id)
    with pytest.raises(ProvisionError, match="inputs changed or are unavailable"):
        runner.create_job(node_id, retry_of_job_id=legacy_id)
    fresh_id = runner.create_job(node_id)
    assert runner.job_view(fresh_id)["run_kind"] == "fresh"
    assert runner.job_view(fresh_id)["retry_of_job_id"] is None


def test_api_and_ui_retry_selection(tmp_path, crypto, monkeypatch):
    from fastapi.testclient import TestClient
    from test_smoke import BEARER, PW, build, login

    from wgoctopus_orch import service, webauth

    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, "admin", PW, "admin")
        node = service.create_node(s, "node", "192.0.2.1", "root", crypto=crypto)
        s.flush()
        node_id = node.id
        old = ProvisionJob(node_id=node_id, state="failed", options={})
        s.add(old)
        s.flush()
        old_id = old.id
    with TestClient(app, follow_redirects=False) as client:
        monkeypatch.setattr(app.state.provision, "run_in_background", lambda job_id: None)
        assert login(client).status_code == 200
        page = client.get(f"/ui/nodes/{node_id}")
        assert f'Retry of job #{old_id}' not in page.text
        response = client.post(f"/v1/nodes/{node_id}/provision",
                               headers=BEARER, json={"retry_of_job_id": old_id})
        assert response.status_code == 409, response.text
        with sessions() as s:
            assert s.query(ProvisionJob).filter_by(node_id=node_id).count() == 1
    engine.dispose()


def test_migration_preserves_existing_lineage_dependencies(tmp_path):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text

    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "0036_provision_outputs")
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("PRAGMA foreign_keys=ON"))
        conn.execute(text("INSERT INTO nodes (name, ssh_host, ssh_port, ssh_user, mgmt_mode, agent_port, agent_token_enc, protected, enabled, pinned, created_at) VALUES ('old', 'host', 22, 'root', 'push', 18080, 'token', 0, 1, 0, CURRENT_TIMESTAMP)"))
        conn.execute(text("INSERT INTO provision_jobs (id, node_id, state, options, created_at) VALUES (1, 1, 'failed', '{}', CURRENT_TIMESTAMP)"))
        conn.execute(text("INSERT INTO provision_steps (job_id, seq, name, state, log) VALUES (1, 0, 'test', 'ok', '')"))
        conn.execute(text("INSERT INTO provision_handoffs (node_id, origin_job_id, bootstrap_user, bootstrap_auth_method, status) VALUES (1, 1, 'root', 'unknown', 'pending')"))
    command.upgrade(config, "head")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT run_kind, retry_of_job_id FROM provision_jobs WHERE id=1")).one() == (None, None)
        assert conn.execute(text("SELECT preflight_no_effect FROM provision_jobs WHERE id=1")).scalar_one() is None
        assert conn.execute(text("SELECT origin_job_id FROM provision_handoffs")).scalar_one() == 1
        assert conn.execute(text("SELECT count(*) FROM provision_steps")).scalar_one() == 1
    command.downgrade(config, "0036_provision_outputs")
    engine.dispose()


def test_retry_fails_before_remote_connection(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name="retry-guard", ssh_host="host", ssh_user="root",
                    mgmt_mode="push", agent_token_enc=crypto.encrypt("token"))
        s.add(node)
        s.flush()
        node_id = node.id
        parent = ProvisionJob(node_id=node_id, state="failed", options={})
        s.add(parent)
        s.flush()
        parent_id = parent.id

    def connect(*args):
        pytest.fail("retry opened a remote connection")

    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=connect, steps=[])
    with pytest.raises(ProvisionError, match="inputs changed or are unavailable"):
        runner.create_job(node_id, retry_of_job_id=parent_id)
