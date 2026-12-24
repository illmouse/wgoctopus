import asyncio

import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session
from test_provision_cleanup_runner import run, setup  # noqa: F401

from wgoctopus_orch.models import Node, ProvisionHandoff, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ProvisionError, Step
from wgoctopus_orch.provision_steps import harden, mgmt_user


@pytest.mark.parametrize('field,value', [('agent_port', 19000), ('mgmt_mode', 'pull'), ('name', 'renamed')])
def test_retry_rejects_changed_node_inputs(setup, field, value):  # noqa: F811
    factory, runner, ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    failures = []

    def fail_completion(session):
        if any(isinstance(row, ProvisionHandoff) and row.status == 'completed'
               for row in session.dirty) and not failures:
            failures.append(True)
            raise RuntimeError('completion failed')

    event.listen(Session, 'before_commit', fail_completion)
    try:
        parent = run(runner, node_id, True)
    finally:
        event.remove(Session, 'before_commit', fail_completion)
    with factory.begin() as session:
        setattr(session.get(Node, node_id), field, value)
    with pytest.raises(ProvisionError, match='inputs changed'):
        runner.create_job(node_id, retry_of_job_id=parent)
    with factory() as session:
        assert session.query(ProvisionJob).filter_by(node_id=node_id).count() == 1
    assert ssh.applies == 1


def test_retry_before_cleanup_does_not_require_intent(setup):  # noqa: F811
    factory, runner, ssh, node_id = setup

    calls = []

    async def fail(ctx):
        calls.append(True)
        if len(calls) == 1:
            raise ValueError('failure before cleanup')

    runner.steps = [Step('management user', mgmt_user), Step('health check', fail),
                    Step('host security', harden)]
    parent = run(runner, node_id, True)
    verified = ssh.verifications
    retry = runner.create_job(node_id, {'harden': True, 'bootstrap_auth_policy': 'keyonly'},
                              retry_of_job_id=parent)
    asyncio.run(runner.run_job(retry))
    with factory() as session:
        job = session.get(ProvisionJob, retry)
        assert job.state == 'succeeded', job.error
    assert ssh.verifications > verified
    assert ssh.applies == 1


def test_missing_intent_after_cleanup_started_fails_closed(setup):  # noqa: F811
    from wgoctopus_orch.models import ProvisionCleanupIntent

    factory, runner, ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    failures = []

    def fail_completion(session):
        if any(isinstance(row, ProvisionHandoff) and row.status == 'completed'
               for row in session.dirty) and not failures:
            failures.append(True)
            raise RuntimeError('completion failed')

    event.listen(Session, 'before_commit', fail_completion)
    try:
        parent = run(runner, node_id, True)
    finally:
        event.remove(Session, 'before_commit', fail_completion)
    with factory.begin() as session:
        session.delete(session.get(ProvisionCleanupIntent, node_id))
    verified = ssh.verifications
    with pytest.raises(ProvisionError, match='cleanup recovery context unavailable'):
        runner.create_job(node_id, retry_of_job_id=parent)
    assert ssh.verifications == verified


def test_retry_of_fresh_job_after_completed_handoff(setup):  # noqa: F811
    factory, runner, _ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    initial = run(runner, node_id, True)
    calls = []

    async def health(ctx):
        calls.append(True)
        if len(calls) == 1:
            raise ValueError('health failure')

    runner.steps = [Step('health check', health)]
    fresh = run(runner, node_id, True)
    retry = runner.create_job(node_id, {'harden': True, 'bootstrap_auth_policy': 'keyonly'},
                              retry_of_job_id=fresh)
    asyncio.run(runner.run_job(retry))
    with factory() as session:
        assert session.get(ProvisionJob, initial).state == 'succeeded'
        assert session.get(ProvisionJob, fresh).state == 'failed'
        job = session.get(ProvisionJob, retry)
        assert job.state == 'succeeded', job.error
    assert len(calls) == 2


@pytest.mark.parametrize('damage', [None, 'image', 'image_id', 'agent_image_id', 'agent_version', 'mismatch', 'malformed', 'wrong_ref'])
def test_restored_image_outputs_reach_container_step(setup, damage):  # noqa: F811
    from wgoctopus_orch.provision import ExecResult
    from wgoctopus_orch.provision_steps import image, run_agent

    factory, runner, ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    run(runner, node_id, True)
    runner.settings.agent_image = 'registry/image:1'
    runner.settings.agent_delivery_mode = 'pull'
    original_run = ssh.run
    image_id = 'sha256:' + 'a' * 64

    async def command(cmd, **kwargs):
        if cmd.startswith('docker image inspect') and '.Id' in cmd:
            return ExecResult(0, image_id, '')
        if cmd.startswith('docker image inspect'):
            return ExecResult(0, '1.0', '')
        return await original_run(cmd, **kwargs)

    ssh.run = command
    calls = []

    async def health(ctx):
        calls.append(True)
        if len(calls) == 1:
            raise ValueError('health failure')

    runner.steps = [Step('agent image', image), Step('health check', health),
                    Step('agent container', run_agent)]
    parent = run(runner, node_id, True)
    if damage:
        with factory.begin() as session:
            step = session.query(ProvisionStep).filter_by(job_id=parent, name='agent image').one()
            outputs = dict(step.outputs)
            if damage == 'wrong_ref':
                outputs['image'] = 'registry/other:1'
            elif damage == 'malformed':
                outputs['image_id'] = outputs['agent_image_id'] = 'bad-reference'
            elif damage == 'mismatch':
                outputs['image_id'] = 'different'
            else:
                del outputs[damage]
            step.outputs = outputs
    before = len(ssh.commands)
    if damage:
        with pytest.raises(ProvisionError, match='missing required checkpoint outputs'):
            runner.create_job(node_id, retry_of_job_id=parent)
        assert len(ssh.commands) == before
    else:
        retry = runner.create_job(node_id, retry_of_job_id=parent)
        asyncio.run(runner.run_job(retry))
        with factory() as session:
            job = session.get(ProvisionJob, retry)
            assert job.state == 'succeeded', job.error
            assert session.get(Node, node_id).agent_image_id == image_id
            assert any(command.startswith('docker run ') and image_id in command
                       for command in ssh.commands[before:])


@pytest.mark.parametrize('change', ['identity', 'add', 'edit', 'delete'])
def test_retry_rejects_identity_and_address_changes(setup, change):  # noqa: F811
    from wgoctopus_orch.models import NodeAddress, NodeIdentity

    factory, runner, ssh, node_id = setup
    with factory.begin() as s:
        s.add(NodeIdentity(node_id=node_id, trusted_host='host', trusted_port=22, trusted_key='key1'))
        s.add(NodeAddress(node_id=node_id, address='192.0.2.1', prefix_len=24, interface='eth0'))
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    failures = []
    def fail_completion(session):
        if any(isinstance(row, ProvisionHandoff) and row.status == 'completed'
               for row in session.dirty) and not failures:
            failures.append(True)
            raise RuntimeError('completion failed')
    event.listen(Session, 'before_commit', fail_completion)
    try:
        parent = run(runner, node_id, True)
    finally:
        event.remove(Session, 'before_commit', fail_completion)
    with factory.begin() as s:
        address = s.query(NodeAddress).filter_by(node_id=node_id).one()
        if change == 'identity':
            s.get(NodeIdentity, node_id).trusted_key = 'key2'
        elif change == 'add':
            s.add(NodeAddress(node_id=node_id, address='192.0.2.2'))
        elif change == 'edit':
            address.prefix_len = 25
        else:
            s.delete(address)
    before = len(ssh.commands)
    with pytest.raises(ProvisionError, match='inputs changed'):
        runner.create_job(node_id, retry_of_job_id=parent)
    assert len(ssh.commands) == before


def test_hop_discovery_updates_retry_context(setup, monkeypatch):  # noqa: F811
    from wgoctopus_orch.provision_addresses import hop_network

    factory, runner, _ssh, node_id = setup
    with factory.begin() as s:
        s.get(Node, node_id).kind = 'hop'
    async def scan(_):
        return [{'address': 'host', 'family': 'inet', 'iface': 'eth0', 'scope': 'global'}]
    monkeypatch.setattr('wgoctopus_orch.provision_addresses.scan', scan)
    monkeypatch.setattr('wgoctopus_orch.service.bump_revision', lambda *args: None)
    calls = []
    async def health(_):
        calls.append(True)
        if len(calls) == 1:
            raise ValueError('failure')
    runner.steps = [Step('hop network', hop_network), Step('management user', mgmt_user),
                    Step('health check', health), Step('host security', harden)]
    parent = run(runner, node_id, True)
    with factory() as s:
        assert s.get(ProvisionHandoff, node_id) is not None, s.get(ProvisionJob, parent).error
    retry = runner.create_job(node_id, {'harden': True, 'bootstrap_auth_policy': 'keyonly'},
                              retry_of_job_id=parent)
    asyncio.run(runner.run_job(retry))
    with factory() as s:
        job = s.get(ProvisionJob, retry)
        assert job.state == 'succeeded', job.error
        assert s.get(Node, node_id).wan_interface == 'eth0'
        assert s.get(Node, node_id).hop_ip == 'host'


def test_address_reconciliation_updates_retry_context(setup, monkeypatch):  # noqa: F811
    from wgoctopus_orch.models import NodeAddress
    from wgoctopus_orch.provision_addresses import addresses

    factory, runner, _ssh, node_id = setup
    with factory.begin() as s:
        s.add(NodeAddress(node_id=node_id, address='192.0.2.1'))
    async def scan(_):
        return [{'address': '192.0.2.1', 'iface': 'eth0', 'prefix': 24,
                     'family': 'inet', 'dynamic': True, 'scope': 'global'}]
    monkeypatch.setattr('wgoctopus_orch.provision_addresses.scan', scan)
    calls = []
    async def health(_):
        calls.append(True)
        if len(calls) == 1:
            raise ValueError('failure')
    runner.steps = [Step('addresses', addresses), Step('management user', mgmt_user),
                    Step('health check', health), Step('host security', harden)]
    parent = run(runner, node_id, True)
    retry = runner.create_job(node_id, {'harden': True, 'bootstrap_auth_policy': 'keyonly'},
                              retry_of_job_id=parent)
    asyncio.run(runner.run_job(retry))
    with factory() as s:
        job = s.get(ProvisionJob, retry)
        assert job.state == 'succeeded', job.error
        address = s.query(NodeAddress).filter_by(node_id=node_id).one()
        assert (address.interface, address.prefix_len, address.mode) == ('eth0', 24, 'dynamic')


def test_image_checkpoint_changed_after_submission_fails_before_ssh(setup):  # noqa: F811
    from wgoctopus_orch.provision import ExecResult
    from wgoctopus_orch.provision_steps import image

    factory, runner, ssh, node_id = setup
    runner.steps = [Step('management user', mgmt_user), Step('host security', harden)]
    run(runner, node_id, True)
    runner.settings.agent_image = 'registry/image:1'
    runner.settings.agent_delivery_mode = 'pull'
    original_run = ssh.run

    async def command(cmd, **kwargs):
        if cmd.startswith('docker image inspect') and '.Id' in cmd:
            return ExecResult(0, 'sha256:' + 'a' * 64, '')
        if cmd.startswith('docker image inspect'):
            return ExecResult(0, '1.0', '')
        return await original_run(cmd, **kwargs)

    async def fail(_ctx):
        raise ValueError('health failure')

    ssh.run = command
    runner.steps = [Step('agent image', image), Step('health check', fail)]
    parent = run(runner, node_id, True)
    retry = runner.create_job(node_id, retry_of_job_id=parent)
    with factory.begin() as session:
        step = session.query(ProvisionStep).filter_by(job_id=parent, name='agent image').one()
        step.outputs = {**step.outputs, 'image': 'registry/other:1'}
    before = len(ssh.commands)
    asyncio.run(runner.run_job(retry))
    with factory() as session:
        job = session.get(ProvisionJob, retry)
        assert job.state == 'failed'
        assert 'missing required checkpoint outputs' in job.error
        assert job.preflight_no_effect
    assert len(ssh.commands) == before


@pytest.mark.parametrize('damage', ['invalid_ciphertext', 'invalid_payload', 'identity_drift'])
def test_retry_invalid_cleanup_recovery_is_safe_for_ui_and_api(setup, monkeypatch, damage):  # noqa: F811
    from fastapi.testclient import TestClient
    from test_smoke import BEARER, PW, login

    from wgoctopus_orch import webauth
    from wgoctopus_orch.api import create_app
    from wgoctopus_orch.models import NodeRevision, ProvisionCleanupIntent

    factory, runner, ssh, node_id = setup
    runner.settings.agent_delivery_mode = 'pull'
    failures = []

    def fail_completion(session):
        if any(isinstance(row, ProvisionHandoff) and row.status == 'completed'
               for row in session.dirty) and not failures:
            failures.append(True)
            raise RuntimeError('completion failed')

    event.listen(Session, 'before_commit', fail_completion)
    try:
        parent = run(runner, node_id, True)
    finally:
        event.remove(Session, 'before_commit', fail_completion)
    with factory.begin() as session:
        intent = session.get(ProvisionCleanupIntent, node_id)
        if damage == 'invalid_ciphertext':
            intent.recovery_payload_enc = 'secret-invalid-ciphertext'
        elif damage == 'invalid_payload':
            intent.recovery_payload_enc = runner.crypto.encrypt('secret-invalid-payload')
        else:
            intent.intent_key = 'secret-invalid-identity'
        webauth.create_account(session, 'admin', PW, 'admin')
        session.add(NodeRevision(node_id=node_id, desired_revision=1))
        assert session.get(ProvisionJob, parent).state == 'failed'
    before_commands, before_applies = len(ssh.commands), ssh.applies
    with pytest.raises(ProvisionError, match='cleanup recovery context unavailable') as exc:
        runner.create_job(node_id, retry_of_job_id=parent)
    assert 'secret-' not in str(exc.value)

    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    monkeypatch.setenv('WGOCTOPUS_API_TOKEN', 'test-admin-token')
    monkeypatch.setenv('WGOCTOPUS_WEB_ENABLED', 'true')
    monkeypatch.setenv('WGOCTOPUS_KEY_ROTATION_INTERVAL', '0')
    monkeypatch.setenv('WGOCTOPUS_WEB_COOKIE_SECURE', 'false')
    app = create_app(session_factory=factory,
                     crypto=runner.crypto, migrate=False, provision=runner)
    with TestClient(app, follow_redirects=False) as client:
        assert login(client).status_code == 200
        page = client.get(f'/ui/nodes/{node_id}')
        assert page.status_code == 200, page.text
        assert f'<option value="{parent}"' not in page.text
        response = client.post(f'/v1/nodes/{node_id}/provision', headers=BEARER,
                               json={'retry_of_job_id': parent})
        assert response.status_code == 409
        assert response.json()['detail']['detail'] == (
            'cleanup recovery context unavailable; manual reconciliation required')
        assert 'secret-' not in response.text
    with factory() as session:
        assert session.query(ProvisionJob).filter_by(node_id=node_id).count() == 1
    assert len(ssh.commands) == before_commands
    assert ssh.applies == before_applies
