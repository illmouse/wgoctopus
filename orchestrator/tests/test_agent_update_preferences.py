from sqlalchemy import select
from test_smoke import add_node, csrf_of, login, ui  # noqa: F401

from wgoctopus_orch.models import Node, ProvisionJob
from wgoctopus_orch.provision import ProvisionRunner


def test_agent_update_preferences_commit_only_with_job(ui, monkeypatch):  # noqa: F811
    client, sessions = ui
    node_id = add_node(client)['id']
    assert login(client).status_code == 200
    monkeypatch.setattr(ProvisionRunner, 'run_in_background', lambda self, job_id: None)
    with sessions.begin() as session:
        node = session.get(Node, node_id)
        node.provision_options = {'delivery_mode': 'pull', 'agent_image_id': 'old'}
        active = ProvisionJob(node_id=node_id, state='running', options={})
        session.add(active)
        session.flush()
        active_id = active.id

    form = {'delivery_mode': 'pull', 'agent_image_id': 'new'}
    response = client.post(f'/ui/nodes/{node_id}/agent-update', headers=csrf_of(client), data=form)
    assert 'provisioning already in progress' in response.text
    with sessions.begin() as session:
        assert session.get(Node, node_id).provision_options == {'delivery_mode': 'pull', 'agent_image_id': 'old'}
        assert len(session.scalars(select(ProvisionJob)).all()) == 1
        session.get(ProvisionJob, active_id).state = 'failed'

    response = client.post(f'/ui/nodes/{node_id}/agent-update', headers=csrf_of(client), data=form)
    assert response.status_code == 204
    with sessions() as session:
        assert session.get(Node, node_id).provision_options == form
        assert len(session.scalars(select(ProvisionJob)).all()) == 2


def test_provision_form_explains_retry_options(ui):  # noqa: F811
    client, _sessions = ui
    node_id = add_node(client)['id']
    assert login(client).status_code == 200
    page = client.get(f'/ui/nodes/{node_id}')
    assert page.status_code == 200
    assert 'Image and delivery selections apply only to a fresh run.' in page.text
    assert 'original options, which cannot be changed here.' in page.text


def test_agent_update_manual_handoff_missing_fingerprint_preserves_preferences(ui, monkeypatch):  # noqa: F811
    from threading import Event

    from wgoctopus_orch.models import ProvisionHandoff

    client, sessions = ui
    node_id = add_node(client)['id']
    assert login(client).status_code == 200
    original_preferences = {'delivery_mode': 'pull', 'agent_image_id': 'old'}
    with sessions.begin() as session:
        session.get(Node, node_id).provision_options = original_preferences
        session.add(ProvisionHandoff(node_id=node_id, status='manual_action',
                                     bootstrap_user='root', original_host='127.0.0.1',
                                     original_port=22))

    finished = Event()
    run_in_background = ProvisionRunner.run_in_background

    def track_job(self, job_id):
        task = run_in_background(self, job_id)
        task.add_done_callback(lambda _: finished.set())
        return task

    monkeypatch.setattr(ProvisionRunner, 'run_in_background', track_job)
    response = client.post(f'/ui/nodes/{node_id}/agent-update', headers=csrf_of(client),
                           data={'delivery_mode': 'pull', 'agent_image_id': 'new'})
    assert response.status_code == 204
    assert finished.wait(10), 'background provisioning job did not finish'
    with sessions() as session:
        job = session.scalar(select(ProvisionJob).where(ProvisionJob.node_id == node_id))
        assert job.state == 'failed'
        assert 'approved SSH host key fingerprint is required' in job.error
        assert session.get(Node, node_id).provision_options == original_preferences


def test_agent_update_checks_handoff_at_job_creation(ui, monkeypatch):  # noqa: F811
    from wgoctopus_orch.models import ProvisionHandoff

    client, sessions = ui
    node_id = add_node(client)['id']
    assert login(client).status_code == 200
    original_preferences = {'delivery_mode': 'pull', 'agent_image_id': 'old'}
    with sessions.begin() as session:
        session.get(Node, node_id).provision_options = original_preferences

    create_job = ProvisionRunner.create_job

    def handoff_before_create(self, *args, **kwargs):
        with sessions.begin() as session:
            session.add(ProvisionHandoff(node_id=node_id, status='manual_action',
                                         bootstrap_user='root', original_host='127.0.0.1',
                                         original_port=22))
        return create_job(self, *args, **kwargs)

    monkeypatch.setattr(ProvisionRunner, 'create_job', handoff_before_create)
    monkeypatch.setattr(ProvisionRunner, 'run_in_background', lambda self, job_id: None)
    response = client.post(f'/ui/nodes/{node_id}/agent-update', headers=csrf_of(client),
                           data={'delivery_mode': 'pull', 'agent_image_id': 'new'})
    assert response.status_code == 204
    with sessions() as session:
        assert session.get(Node, node_id).provision_options == original_preferences
        assert session.scalar(select(ProvisionJob).where(ProvisionJob.node_id == node_id))
