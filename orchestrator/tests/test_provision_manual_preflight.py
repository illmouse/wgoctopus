import json
from types import SimpleNamespace

import asyncssh
import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Node, ProvisionHandoff
from wgoctopus_orch import provision_manual_preflight as preflight
from wgoctopus_orch.provision import ProvisionError, ProvisionRunner
from wgoctopus_orch.provision_steps import restricted_authorized_keys


class Stream:
    def __init__(self, value=b''):
        self.value, self.written = value, b''

    def write(self, data):
        self.written += data

    async def drain(self):
        pass

    def write_eof(self):
        pass

    async def read(self, size):
        result, self.value = self.value[:size], self.value[size:]
        return result


class Process:
    def __init__(self, response):
        self.stdin, self.stdout, self.stderr = Stream(), Stream(response), Stream()
        self.exit_status = 0
        self.closed = False

    async def wait_closed(self):
        pass

    def close(self):
        self.closed = True


@pytest.fixture
def setup(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    key = asyncssh.generate_private_key('ssh-ed25519')
    with factory.begin() as s:
        node = Node(name='preflight', ssh_host='host.invalid', ssh_port=2222, ssh_user='manager',
                    agent_port=51820, mgmt_mode='push', agent_token_enc=crypto.encrypt('token'),
                    ssh_private_key_enc=crypto.encrypt(key.export_private_key().decode()),
                    ssh_public_key=key.export_public_key().decode())
        s.add(node)
        s.flush()
        node_id = node.id
        s.add(ProvisionHandoff(node_id=node_id, status='manual_action', bootstrap_user='root',
                               original_host='host.invalid', original_port=2222, management_user='manager'))
    return factory, node_id, key


@pytest.mark.asyncio
async def test_preflight_pinned_transport(setup, crypto, monkeypatch):
    factory, node_id, key = setup
    host_key = asyncssh.generate_private_key('ssh-ed25519')
    process = Process(b'{"verified":true}\n')
    seen = {}

    class Connection:
        async def create_process(self, command, **kwargs):
            seen['command'] = command
            return process

        def close(self):
            seen['closed'] = True

        async def wait_closed(self):
            pass

    async def connect(host, **kwargs):
        seen.update(host=host, **kwargs)
        verifier = kwargs['client_factory']()
        assert verifier.validate_host_public_key(host, host, 2222, host_key)
        assert not verifier.validate_host_public_key(host, host, 2222, key)
        return Connection()

    monkeypatch.setattr(asyncssh, 'connect', connect)
    runner = ProvisionRunner(factory, crypto, SimpleNamespace(ssh_connect_timeout=5), steps=[])
    assert await runner.manual_action_preflight(node_id, host_key.get_fingerprint()) == {
        'verified': True, 'status': 'manual_action'}
    request = json.loads(process.stdin.written)
    assert request['key'] == restricted_authorized_keys(key.export_public_key().decode(), 51820)
    assert request['name'] == 'manager'
    assert 'verify_account' in request['sources']['provision_account_verify']
    assert (seen['host'], seen['port'], seen['username']) == ('host.invalid', 2222, 'manager')
    assert seen['password_auth'] is False and seen['agent_path'] is None
    assert seen['command'].startswith('sudo -n python3 -I -S -c ')
    assert process.closed and seen['closed']
    with factory() as s:
        assert s.get(ProvisionHandoff, node_id).status == 'manual_action'


@pytest.mark.asyncio
async def test_refuses_missing_or_changed_endpoint(setup, crypto, monkeypatch):
    factory, node_id, key = setup

    async def forbidden(*args, **kwargs):
        pytest.fail('must not connect')

    monkeypatch.setattr(asyncssh, 'connect', forbidden)
    settings = SimpleNamespace(ssh_connect_timeout=5)
    with pytest.raises(ProvisionError, match='fingerprint'):
        await preflight.manual_action_preflight(factory, crypto, settings, node_id, None)
    with factory.begin() as s:
        s.get(Node, node_id).ssh_port = 22
    with pytest.raises(ProvisionError, match='endpoint'):
        await preflight.manual_action_preflight(factory, crypto, settings, node_id, key.get_fingerprint())


@pytest.mark.asyncio
async def test_refuses_verifier_failure(setup, crypto, monkeypatch):
    factory, node_id, key = setup
    process = Process(b'')
    process.exit_status = 1

    class Connection:
        async def create_process(self, *args, **kwargs):
            return process

        def close(self):
            pass

        async def wait_closed(self):
            pass

    async def connect(*args, **kwargs):
        return Connection()

    monkeypatch.setattr(asyncssh, 'connect', connect)
    with pytest.raises(ProvisionError, match='verification refused'):
        await preflight.manual_action_preflight(factory, crypto, SimpleNamespace(ssh_connect_timeout=5),
                                                node_id, key.get_fingerprint())
    assert process.closed


@pytest.mark.asyncio
@pytest.mark.parametrize('response, refused', [(b'{"verified":true}', False), (b'', True)])
async def test_supplied_executor_never_reconnects(setup, monkeypatch, response, refused):
    factory, node_id, _ = setup
    process = Process(response)
    if refused:
        process.exit_status = 1

    class Connection:
        async def create_process(self, *args, **kwargs):
            return process

    class Executor:
        conn = Connection()

        async def close(self):
            pytest.fail('caller owns the executor')

    async def forbidden(*args, **kwargs):
        pytest.fail('must not reconnect')

    monkeypatch.setattr(preflight, 'open_pinned_management_executor', forbidden)
    monkeypatch.setattr(asyncssh, 'connect', forbidden)
    with factory() as session:
        snapshot = preflight._snapshot(session, node_id)
    if refused:
        with pytest.raises(ProvisionError, match='verification refused'):
            await preflight.verify_manual_handoff(factory, node_id, Executor(), snapshot)
    else:
        assert await preflight.verify_manual_handoff(factory, node_id, Executor(), snapshot) == {
            'verified': True, 'status': 'manual_action'}
    assert process.closed
    with factory() as session:
        assert preflight._snapshot(session, node_id) == snapshot


@pytest.mark.asyncio
@pytest.mark.parametrize('model, field, value', [
    (Node, 'ssh_host', 'changed.invalid'),
    (Node, 'ssh_private_key_enc', 'changed'),
    (Node, 'ssh_public_key', 'changed'),
    (ProvisionHandoff, 'bootstrap_user', 'changed'),
    (ProvisionHandoff, 'bootstrap_public_key', 'changed'),
    (ProvisionHandoff, 'harden_opt_in', True),
])
async def test_supplied_executor_refuses_snapshot_changes(setup, model, field, value):
    factory, node_id, _ = setup
    with factory() as session:
        snapshot = preflight._snapshot(session, node_id)
    process = Process(b'{"verified":true}')

    class Connection:
        async def create_process(self, *args, **kwargs):
            with factory.begin() as session:
                setattr(session.get(model, node_id), field, value)
            return process

    with pytest.raises(ProvisionError, match='changed'):
        await preflight.verify_manual_handoff(factory, node_id, SimpleNamespace(conn=Connection()), snapshot)
    assert process.closed


@pytest.mark.asyncio
@pytest.mark.parametrize('approved, response, sudo_rc', [
    (True, b'{"verified":true}', 0), (False, b'', 0), (True, b'', 0),
    (True, b'{"verified":true}', 1),
])
async def test_runner_manual_continuation(setup, crypto, monkeypatch, approved, response, sudo_rc):
    from wgoctopus_orch.models import ProvisionJob, ProvisionStep
    from wgoctopus_orch.provision import ExecResult, Step
    from wgoctopus_orch.provision_steps import harden, mgmt_user, run_agent, wait_healthy
    from sqlalchemy import select

    factory, node_id, old_key = setup
    host_key = asyncssh.generate_private_key('ssh-ed25519')
    process = Process(response)
    effects = []
    connections = []
    installed = []

    class Connection:
        async def create_process(self, command, **kwargs):
            if command.startswith('sudo -n flock -x '):
                from conftest import LockProcess
                return LockProcess()
            assert command.startswith('sudo -n python3 -I -S -c ')
            return process

        async def run(self, command, **kwargs):
            assert command == 'sudo -n true'
            with factory() as s:
                assert s.get(Node, node_id).ssh_public_key.split()[:2] == old_key.export_public_key().decode().split()[:2]
            effects.append('sudo')
            return SimpleNamespace(exit_status=sudo_rc)

        def close(self):
            effects.append('closed')

        async def wait_closed(self):
            pass

    async def connect(host, **kwargs):
        connections.append(kwargs['client_keys'][0].export_public_key().decode().split()[:2])
        assert kwargs['client_factory']().validate_host_public_key(host, host, 2222, host_key)
        return Connection()

    async def prepare_image(ctx):
        ctx.extra['image'] = 'test-image'

    async def health_run(self, command, **kwargs):
        if command.startswith('python3 -c '):
            installed.append(kwargs['stdin'])
        if command.startswith('docker rm'):
            effects.append('remove')
        elif command.startswith('docker run'):
            effects.append('install')
        elif command.startswith('curl '):
            effects.append('health')
        return ExecResult(0, '', '')

    monkeypatch.setattr(asyncssh, 'connect', connect)
    monkeypatch.setattr('wgoctopus_orch.provision.SshExecutor.run', health_run)
    runner = ProvisionRunner(factory, crypto, SimpleNamespace(ssh_connect_timeout=5),
        steps=[Step('account', mgmt_user), Step('security', harden),
               Step('image', prepare_image), Step('agent', run_agent), Step('health', wait_healthy)])
    options = {'approved_host_fingerprint': host_key.get_fingerprint()} if approved else {}
    job_id = runner.create_job(node_id, options)
    await runner.run_job(job_id)
    with factory() as s:
        job = s.get(ProvisionJob, job_id)
        steps = list(s.scalars(select(ProvisionStep).where(ProvisionStep.job_id == job_id).order_by(ProvisionStep.seq)))
        assert s.get(ProvisionHandoff, node_id).status == 'manual_action'
        if approved and response and not sudo_rc:
            assert job.state == 'succeeded', job.error
            assert [step.state for step in steps] == ['ok', 'skipped', 'ok', 'ok', 'ok']
            assert len(connections) == 2
            assert connections[0] == old_key.export_public_key().decode().split()[:2]
            assert connections[1] != connections[0]
            assert connections[1] == s.get(Node, node_id).ssh_public_key.split()[:2]
            assert ' '.join(connections[1]).encode() in installed[0]
            assert 'security hardening disabled' in steps[1].log
            assert effects == ['sudo', 'remove', 'install', 'health', 'closed', 'closed']
        else:
            assert job.state == 'failed'
            assert s.get(Node, node_id).ssh_public_key.split()[:2] == old_key.export_public_key().decode().split()[:2]
            if sudo_rc:
                assert 'passwordless sudo' in job.error
            assert 'install' not in effects and 'health' not in effects
    assert len(connections) == (2 if approved and response else int(approved))


@pytest.mark.asyncio
@pytest.mark.parametrize('code,stderr,expected', [
    ('account_missing', b'', 'account identity not found'),
    ('account_mismatch', b'', 'account identity mismatch'),
    ('key_missing', b'', 'authorized keys missing'),
    ('key_mismatch', b'', 'authorized keys mismatch'),
    (None, b'sudo: secret diagnostic', 'sudo or verifier failed'),
    ('secret output', b'', 'sudo or verifier failed'),
])
async def test_safe_failure_diagnostics(setup, code, stderr, expected):
    factory, node_id, _ = setup
    response = json.dumps({'error': code}, separators=(',', ':')).encode() if code else b''
    process = Process(response)
    process.stderr = Stream(stderr)
    process.exit_status = 1

    class Connection:
        async def create_process(self, *args, **kwargs):
            return process

    with factory() as session:
        snapshot = preflight._snapshot(session, node_id)
    with pytest.raises(ProvisionError, match=expected) as exc:
        await preflight.verify_manual_handoff(factory, node_id, SimpleNamespace(conn=Connection()), snapshot)
    assert 'secret' not in str(exc.value)
    assert process.closed
