import pytest
from sqlalchemy import select
from test_provision_cleanup_runner import run, setup  # noqa: F401

from wgoctopus_orch.models import Node, ProvisionJob
from wgoctopus_orch.provision import ProvisionError, Step
from wgoctopus_orch.provision_steps import harden, mgmt_user


def test_stale_retry_does_not_change_preferences_or_create_job(setup):  # noqa: F811
    factory, runner, _ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    parent = run(runner, node_id, True)
    with factory.begin() as session:
        session.get(ProvisionJob, parent).state = 'failed'
        session.get(Node, node_id).agent_port += 1
        before = dict(session.get(Node, node_id).provision_options or {})
        count = len(session.scalars(select(ProvisionJob)).all())
    with pytest.raises(ProvisionError, match='inputs changed'):
        runner.create_job(node_id, retry_of_job_id=parent)
    with pytest.raises(ProvisionError):
        runner.create_job(node_id, retry_of_job_id=parent, preference_options={'image': 'changed'})
    with factory() as session:
        assert (session.get(Node, node_id).provision_options or {}) == before
        assert len(session.scalars(select(ProvisionJob)).all()) == count


def test_legacy_retry_not_offered_or_accepted(tmp_path, crypto, monkeypatch):
    from fastapi.testclient import TestClient
    from test_smoke import BEARER, PW, build, csrf_of, login

    from wgoctopus_orch import service, webauth

    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as session:
        webauth.create_account(session, 'admin', PW, 'admin')
        node = service.create_node(session, 'node', '192.0.2.1', 'root', crypto=crypto)
        session.flush()
        node_id = node.id
        job = ProvisionJob(node_id=node_id, state='failed', options={})
        session.add(job)
        session.flush()
        parent = job.id
        preferences = dict(node.provision_options or {})
    with TestClient(app, follow_redirects=False) as client:
        assert login(client).status_code == 200
        assert f'<option value="{parent}"' not in client.get(f'/ui/nodes/{node_id}').text
        response = client.post(f'/v1/nodes/{node_id}/provision', headers=BEARER,
                               json={'retry_of_job_id': parent})
        assert response.status_code >= 400
        client.post(f'/ui/nodes/{node_id}/provision', headers=csrf_of(client),
                    data={'retry_of_job_id': str(parent), 'delivery_mode': 'push'})
    with sessions() as session:
        assert len(session.scalars(select(ProvisionJob)).all()) == 1
        assert (session.get(Node, node_id).provision_options or {}) == preferences
    engine.dispose()


@pytest.mark.parametrize(
    'options,expected',
    [
        ({}, {'login_user': 'saved', 'image': 'registry/default:1', 'delivery_mode': 'pull'}),
        ({'login_user': '', 'image': '', 'delivery_mode': None},
         {'login_user': 'saved', 'image': 'registry/default:1', 'delivery_mode': 'pull'}),
        ({'image_archive': '/tmp/agent.tar'},
         {'login_user': 'saved', 'image': 'registry/default:1', 'delivery_mode': 'push'}),
        ({'login_user': 'explicit', 'image': 'registry/explicit:2', 'delivery_mode': 'pull',
          'image_archive': '/tmp/agent.tar'},
         {'login_user': 'explicit', 'image': 'registry/explicit:2', 'delivery_mode': 'pull'}),
    ],
)
def test_fresh_job_snapshots_effective_defaults(setup, options, expected):  # noqa: F811
    factory, runner, _ssh, node_id = setup
    runner.settings.agent_image = 'registry/default:1'
    runner.settings.agent_delivery_mode = 'pull'
    with factory.begin() as session:
        node = session.get(Node, node_id)
        node.ssh_private_key_enc = None
        node.provision_options = {'login_user': 'saved'}
    job_id = runner.create_job(node_id, options)
    with factory() as session:
        stored = session.get(ProvisionJob, job_id).options
        assert {key: stored[key] for key in expected} == expected


@pytest.mark.parametrize('overrides', [
    {},
    {'image': 'registry/explicit:2', 'delivery_mode': 'push'},
    {'image': 'registry/explicit:2'},
    {'delivery_mode': 'push'},
])
def test_retry_preserves_effective_image_and_delivery_after_default_changes(setup, overrides):  # noqa: F811
    import asyncio

    factory, runner, _ssh, node_id = setup
    runner.settings.agent_image = 'registry/original:1'
    runner.settings.agent_delivery_mode = 'pull'
    calls = []

    async def health(ctx):
        calls.append(dict(ctx.options))
        if len(calls) == 1:
            raise ValueError('retry health check')

    runner.steps = [Step('management user', mgmt_user), Step('health check', health),
                    Step('host security', harden)]
    options = {'harden': True, 'bootstrap_auth_policy': 'keyonly', **overrides}
    parent = runner.create_job(node_id, options)
    asyncio.run(runner.run_job(parent))
    with factory() as session:
        original = dict(session.get(ProvisionJob, parent).options)
        assert session.get(ProvisionJob, parent).state == 'failed'
    runner.settings.agent_image = 'registry/changed:3'
    runner.settings.agent_delivery_mode = 'push'
    retry = runner.create_job(node_id, retry_of_job_id=parent)
    runner.settings.agent_image = 'registry/changed-again:4'
    runner.settings.agent_delivery_mode = 'pull'
    asyncio.run(runner.run_job(retry))
    with factory() as session:
        job = session.get(ProvisionJob, retry)
        assert job.state == 'succeeded', job.error
        assert job.options == original
    assert calls == [original, original]
    assert original['image'] == overrides.get('image', 'registry/original:1')
    assert original['delivery_mode'] == overrides.get('delivery_mode', 'pull')


def test_retry_still_rejects_changed_non_overridden_setting(setup):  # noqa: F811
    factory, runner, _ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    parent = run(runner, node_id, True)
    with factory.begin() as session:
        session.get(ProvisionJob, parent).state = 'failed'
    runner.settings.fail2ban_ignoreip = '192.0.2.0/24'
    with pytest.raises(ProvisionError, match='inputs changed'):
        runner.create_job(node_id, retry_of_job_id=parent)


def test_old_checkpoint_context_remains_usable_when_defaults_unchanged(setup):  # noqa: F811
    import asyncio

    from wgoctopus_orch.provision import checkpoint_context

    factory, runner, _ssh, node_id = setup
    calls = []

    async def health(ctx):
        calls.append(True)
        if len(calls) == 1:
            raise ValueError('retry health check')

    runner.steps = [Step('management user', mgmt_user), Step('health check', health),
                    Step('host security', harden)]
    parent = runner.create_job(node_id, {'harden': True, 'bootstrap_auth_policy': 'keyonly',
                                         'image': 'registry/override:1', 'delivery_mode': 'push'})
    asyncio.run(runner.run_job(parent))
    with factory.begin() as session:
        session.get(ProvisionJob, parent).checkpoint_context = checkpoint_context(
            session, session.get(Node, node_id), runner.settings)
    retry = runner.create_job(node_id, retry_of_job_id=parent)
    asyncio.run(runner.run_job(retry))
    with factory() as session:
        job = session.get(ProvisionJob, retry)
        assert job.state == 'succeeded', job.error
