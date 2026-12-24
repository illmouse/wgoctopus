import pytest
from sqlalchemy import select
from test_smoke import add_node, csrf_of, login, ui  # noqa: F401

from wgoctopus_orch.models import Node, ProvisionHandoff, ProvisionJob
from wgoctopus_orch.provision import ProvisionRunner


def test_fresh_manual_handoff_preserves_preferences(ui, monkeypatch):  # noqa: F811
    from threading import Event

    client, sessions = ui
    node_id = add_node(client)['id']
    assert login(client).status_code == 200
    original = {'delivery_mode': 'pull', 'agent_image_id': 'old'}
    with sessions.begin() as session:
        session.get(Node, node_id).provision_options = original
        session.add(ProvisionHandoff(node_id=node_id, status='manual_action',
                                     bootstrap_user='root', original_host='127.0.0.1',
                                     original_port=22))
    finished = Event()
    run = ProvisionRunner.run_in_background

    def track(self, job_id):
        task = run(self, job_id)
        task.add_done_callback(lambda _: finished.set())
        return task

    monkeypatch.setattr(ProvisionRunner, 'run_in_background', track)
    response = client.post(f'/ui/nodes/{node_id}/provision', headers=csrf_of(client),
                           data={'delivery_mode': 'pull', 'agent_image_id': 'new'})
    assert response.status_code == 204
    assert finished.wait(10)
    with sessions() as session:
        job = session.scalar(select(ProvisionJob).where(ProvisionJob.node_id == node_id))
        assert job.state == 'failed'
        assert 'approved SSH host key fingerprint is required' in job.error
        assert session.get(Node, node_id).provision_options == original


@pytest.mark.parametrize('route', ['provision', 'agent-update'])
def test_ui_inherits_latest_preferences_at_job_creation(ui, monkeypatch, route):  # noqa: F811
    client, sessions = ui
    node_id = add_node(client)['id']
    assert login(client).status_code == 200
    with sessions.begin() as session:
        session.get(Node, node_id).provision_options = {'delivery_mode': 'pull', 'agent_image_id': 'old'}
    create = ProvisionRunner.create_job

    def update_before_create(self, *args, **kwargs):
        with sessions.begin() as session:
            session.get(Node, node_id).provision_options = {'delivery_mode': 'pull', 'agent_image_id': 'latest'}
        return create(self, *args, **kwargs)

    monkeypatch.setattr(ProvisionRunner, 'create_job', update_before_create)
    monkeypatch.setattr(ProvisionRunner, 'run_in_background', lambda self, job_id: None)
    response = client.post(f'/ui/nodes/{node_id}/{route}', headers=csrf_of(client), data={})
    assert response.status_code == 204
    with sessions() as session:
        job = session.scalar(select(ProvisionJob).where(ProvisionJob.node_id == node_id))
        assert job.options['agent_image_id'] == 'latest'
        assert session.get(Node, node_id).provision_options['agent_image_id'] == 'latest'


def test_agent_update_audit_failure_rolls_back_job_and_preferences(ui, monkeypatch):  # noqa: F811
    from wgoctopus_orch import service

    client, sessions = ui
    node_id = add_node(client)['id']
    assert login(client).status_code == 200
    original = {'delivery_mode': 'pull', 'agent_image_id': 'old'}
    with sessions.begin() as session:
        session.get(Node, node_id).provision_options = original
    scheduled = []
    monkeypatch.setattr(ProvisionRunner, 'run_in_background', lambda self, job_id: scheduled.append(job_id))
    event = service._event

    def fail_audit(session, kind, subject, data=None):
        if kind == 'agent.update_started':
            raise RuntimeError('audit failure')
        return event(session, kind, subject, data)

    monkeypatch.setattr(service, '_event', fail_audit)
    with pytest.raises(RuntimeError, match='audit failure'):
        client.post(f'/ui/nodes/{node_id}/agent-update', headers=csrf_of(client),
                    data={'delivery_mode': 'pull', 'agent_image_id': 'new'})
    with sessions() as session:
        assert session.get(Node, node_id).provision_options == original
        assert not session.scalars(select(ProvisionJob).where(ProvisionJob.node_id == node_id)).all()
    assert not scheduled
