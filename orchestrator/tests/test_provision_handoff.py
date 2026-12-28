import asyncio
import shlex

import asyncssh
import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Node, ProvisionHandoff, ProvisionJob
from wgoctopus_orch.provision import ExecResult, ProvisionError, ProvisionRunner, Step
from wgoctopus_orch.provision_steps import harden, mgmt_user


BOOTSTRAP_KEY = asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip()


class FakeExecutor:
    bootstrap_user = 'root'
    bootstrap_auth_policy = 'keyonly'
    bootstrap_auth_method = 'publickey'
    bootstrap_public_key = BOOTSTRAP_KEY

    def __init__(self, fail=False):
        self.fail = fail
        self.commands = []
        self.accounts = set()
        self.verifications = 0

    async def run(self, cmd, **kwargs):
        self.commands.append(cmd)
        if cmd.startswith("getent passwd ") and 'command -v openssl' in cmd:
            return ExecResult(0, '', '')
        if cmd.startswith("getent passwd "):
            name = shlex.split(cmd)[2]
            if name in self.accounts:
                return ExecResult(0, f"{name}:x:1000:1000::/home/{name}:/bin/bash\n", "")
            return ExecResult(2, "", "")
        if cmd.startswith("python3 -c "):
            name = shlex.split(cmd)[-1]
            self.accounts.add(name)
        return ExecResult(0, '', '')

    async def verify_management(self, node, settings):
        self.verifications += 1
        assert node.ssh_user == 'wgoctopus'
        assert asyncssh.import_private_key(settings.decrypt(node.ssh_private_key_enc))
        if self.fail:
            raise ProvisionError('verification failed')

    async def close(self):
        pass


@pytest.fixture
def setup_runner(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='handoff', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('agent-token'), ssh_password_enc=crypto.encrypt('password'))
        s.add(node)
        s.flush()
        node_id = node.id
    executor = FakeExecutor()
    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: executor,
                             steps=[Step('management', mgmt_user), Step('security', harden)])
    return factory, runner, executor, node_id


def test_deferred_handoff_persists_checkpoint(setup_runner, crypto):
    factory, runner, executor, node_id = setup_runner
    job = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        node = s.get(Node, node_id)
        checkpoint = s.get(ProvisionHandoff, node_id)
        assert (node.ssh_user, node.ssh_password_enc) == ('wgoctopus', None)
        private = crypto.decrypt(node.ssh_private_key_enc)
        assert private.startswith('-----BEGIN OPENSSH PRIVATE KEY-----')
        assert (checkpoint.bootstrap_user, checkpoint.bootstrap_public_key, checkpoint.status) == (
            'root', BOOTSTRAP_KEY, 'deferred')
        assert s.get(ProvisionJob, job).state == 'succeeded'
        assert private not in str(s.get(ProvisionJob, job).options)
    assert executor.accounts == {"wgoctopus"}


def test_new_job_rotates_key_and_preserves_checkpoint(setup_runner, crypto):
    factory, runner, executor, node_id = setup_runner
    job = runner.create_job(node_id, {"harden": False})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        assert s.get(ProvisionJob, job).state == "succeeded"
        private = crypto.decrypt(s.get(Node, node_id).ssh_private_key_enc)
    assert executor.accounts == {"wgoctopus"}
    assert executor.verifications == 1
    command_count = len(executor.commands)
    executor.bootstrap_user = 'wgoctopus'
    executor.bootstrap_public_key = 'ssh-ed25519 another-key'
    retry = runner.create_job(node_id, {})
    asyncio.run(runner.run_job(retry))
    with factory() as s:
        checkpoint = s.get(ProvisionHandoff, node_id)
        assert (checkpoint.bootstrap_user, checkpoint.bootstrap_public_key, checkpoint.status) == (
            'root', BOOTSTRAP_KEY, 'deferred')
        assert s.get(ProvisionJob, retry).state == 'succeeded'
        assert crypto.decrypt(s.get(Node, node_id).ssh_private_key_enc) != private
    assert len(executor.commands) > command_count
    assert executor.verifications == 2


@pytest.mark.parametrize('auth_method', ['unknown', 'password'])
def test_unverified_auth_does_not_checkpoint_configured_key(setup_runner, auth_method):
    factory, runner, executor, node_id = setup_runner
    executor.bootstrap_auth_method = auth_method
    job = runner.create_job(node_id, {})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        checkpoint = s.get(ProvisionHandoff, node_id)
        assert checkpoint.bootstrap_auth_method == auth_method
        assert checkpoint.bootstrap_public_key is None
        assert checkpoint.status == 'manual_action'


def test_same_user_protects_original_key(setup_runner):
    factory, runner, executor, node_id = setup_runner
    executor.bootstrap_user = 'wgoctopus'
    job = runner.create_job(node_id, {})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        checkpoint = s.get(ProvisionHandoff, node_id)
        assert checkpoint.status == 'protected'
        assert checkpoint.bootstrap_public_key == executor.bootstrap_public_key


def test_existing_checkpoint_is_not_rewritten(setup_runner):
    factory, runner, _executor, node_id = setup_runner
    with factory.begin() as s:
        s.add(ProvisionHandoff(node_id=node_id, bootstrap_user='original',
            bootstrap_public_key='ssh-ed25519 old-key', status='completed'))
    job = runner.create_job(node_id, {})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        checkpoint = s.get(ProvisionHandoff, node_id)
        assert (checkpoint.bootstrap_user, checkpoint.bootstrap_public_key,
                checkpoint.bootstrap_auth_method, checkpoint.status) == (
                    'original', 'ssh-ed25519 old-key', 'unknown', 'completed')


def test_verification_failure_keeps_bootstrap_credentials(setup_runner, crypto):
    factory, runner, executor, node_id = setup_runner
    executor.fail = True
    job = runner.create_job(node_id, {})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        node = s.get(Node, node_id)
        assert node.ssh_user == 'root'
        assert node.ssh_private_key_enc is None
        assert crypto.decrypt(node.ssh_password_enc) == 'password'
        assert s.get(ProvisionHandoff, node_id) is None
        assert s.get(ProvisionJob, job).state == 'failed'


def test_missing_verifier_fails_closed(setup_runner):
    factory, runner, executor, node_id = setup_runner
    executor.verify_management = None
    job = runner.create_job(node_id, {})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        assert s.get(Node, node_id).ssh_user == 'root'
        assert s.get(ProvisionHandoff, node_id) is None
        assert 'verification' in s.get(ProvisionJob, job).error


def test_commit_failure_rolls_back_handoff(setup_runner, crypto):
    from sqlalchemy import event

    factory, runner, _executor, node_id = setup_runner
    job = runner.create_job(node_id, {})

    def fail_insert(mapper, connection, target):
        raise RuntimeError('database write failed')

    event.listen(ProvisionHandoff, 'before_insert', fail_insert)
    try:
        asyncio.run(runner.run_job(job))
    finally:
        event.remove(ProvisionHandoff, 'before_insert', fail_insert)
    with factory() as s:
        node = s.get(Node, node_id)
        assert node.ssh_user == 'root'
        assert node.ssh_private_key_enc is None
        assert crypto.decrypt(node.ssh_password_enc) == 'password'
        assert s.get(ProvisionHandoff, node_id) is None
        assert s.get(ProvisionJob, job).state == 'failed'


@pytest.mark.parametrize('cancel', [False, True])
def test_late_failure_preserves_handoff(setup_runner, crypto, cancel):
    factory, runner, executor, node_id = setup_runner

    async def late_failure(ctx):
        if cancel:
            raise asyncio.CancelledError()
        raise RuntimeError('late failure')

    runner.steps = [Step('management', mgmt_user), Step('later', late_failure)]
    job = runner.create_job(node_id, {})
    if cancel:
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(runner.run_job(job))
    else:
        asyncio.run(runner.run_job(job))
    with factory() as s:
        node = s.get(Node, node_id)
        checkpoint = s.get(ProvisionHandoff, node_id)
        assert node.ssh_user == 'wgoctopus'
        assert asyncssh.import_private_key(crypto.decrypt(node.ssh_private_key_enc))
        assert node.ssh_password_enc is None
        assert (checkpoint.bootstrap_user, checkpoint.bootstrap_public_key, checkpoint.status) == (
            'root', BOOTSTRAP_KEY, 'pending')
        assert s.get(ProvisionJob, job).state == ('cancelled' if cancel else 'failed')
    assert all('PermitRootLogin' not in cmd and 'AllowUsers' not in cmd for cmd in executor.commands)


@pytest.mark.parametrize('options,consent', [({}, False), ({'harden': False}, False),
                                             ({'harden': True}, True), ({'harden': 1}, False)])
def test_handoff_captures_original_target_and_explicit_consent(setup_runner, options, consent):
    factory, runner, _executor, node_id = setup_runner
    job = runner.create_job(node_id, options)
    asyncio.run(runner.run_job(job))
    with factory() as s:
        checkpoint = s.get(ProvisionHandoff, node_id)
        assert (checkpoint.original_host, checkpoint.original_port, checkpoint.harden_opt_in) == (
            'host', 22, consent)


@pytest.mark.parametrize('identity_drift', [None, 'ssh_host', 'ssh_port', 'ssh_user',
                                             'ssh_public_key', 'ssh_private_key_enc'])
def test_manual_handoff_retry_uses_management_identity(setup_runner, monkeypatch, identity_drift):
    from wgoctopus_orch import provision

    factory, runner, executor, node_id = setup_runner
    executor.bootstrap_auth_method = 'unknown'
    first = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(first))
    with factory.begin() as s:
        assert s.get(ProvisionJob, first).state == 'succeeded'
        s.get(ProvisionHandoff, node_id).status = 'manual_action'
        if identity_drift:
            setattr(s.get(Node, node_id), identity_drift, 2222 if identity_drift == 'ssh_port' else 'changed')

    connected = []
    def approved(session_factory, node):
        if node.ssh_user != 'wgoctopus':
            raise ProvisionError('identity mismatch')
        connected.append(node.ssh_user)
        return object()
    async def open_management(self, node, settings):
        return executor
    monkeypatch.setattr(provision.ssh_identity, 'load_approved_identity', approved)
    monkeypatch.setattr(provision.SshExecutor, 'open_verified_management', open_management)
    runner.executor_factory = provision.open_executor
    runner.steps = []
    retry = runner.create_job(node_id, {})
    asyncio.run(runner.run_job(retry))
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == ('failed' if identity_drift else 'succeeded')
        assert s.get(ProvisionHandoff, node_id).status == 'manual_action'
    assert connected == ([] if identity_drift else ['wgoctopus'])


def test_verified_connection_used_only_after_commit_and_closed(setup_runner):
    factory, runner, bootstrap, node_id = setup_runner
    events = []

    class Management:
        async def run(self, cmd, **kwargs):
            events.append(('management', cmd))
            return ExecResult(0, '', '')

        async def close(self):
            events.append(('close', 'management'))

    management = Management()
    original_close = bootstrap.close

    async def verify(node, settings):
        with factory() as s:
            assert s.get(Node, node_id).ssh_user == 'root'
        events.append(('verified', node.ssh_user))
        return management

    async def close_bootstrap():
        events.append(('close', 'bootstrap'))
        await original_close()

    async def later(ctx):
        with factory() as s:
            assert s.get(Node, node_id).ssh_user == 'wgoctopus'
        assert ctx.executor is management
        await ctx.executor.run('network setup')

    bootstrap.open_verified_management = verify
    bootstrap.close = close_bootstrap
    runner.steps = [Step('management', mgmt_user), Step('network', later)]
    job = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(job))
    assert runner.job_view(job)['state'] == 'succeeded'
    assert bootstrap.commands
    assert events == [('verified', 'wgoctopus'), ('management', 'network setup'),
                      ('close', 'bootstrap'), ('close', 'management')]


def test_verified_connection_closed_when_commit_fails(setup_runner):
    from sqlalchemy import event

    factory, runner, bootstrap, node_id = setup_runner
    closed = []

    class Management:
        async def close(self):
            closed.append('management')

    async def verify(node, settings):
        return Management()

    def fail_insert(mapper, connection, target):
        raise RuntimeError('database write failed')

    bootstrap.open_verified_management = verify
    event.listen(ProvisionHandoff, 'before_insert', fail_insert)
    try:
        job = runner.create_job(node_id, {'harden': False})
        asyncio.run(runner.run_job(job))
    finally:
        event.remove(ProvisionHandoff, 'before_insert', fail_insert)
    assert closed == ['management']
    with factory() as s:
        assert s.get(Node, node_id).ssh_user == 'root'
        assert s.get(ProvisionJob, job).state == 'failed'


def test_management_precedes_network_and_packages():
    from wgoctopus_orch.provision_steps import STEPS

    names = [step.name for step in STEPS]
    assert names.index('management user') < min(names.index(name) for name in
        ('addresses', 'hop network', 'packages', 'docker'))


def test_retry_hardening_reverifies_without_bootstrap(setup_runner, monkeypatch):
    import wgoctopus_orch.provision_steps as steps

    factory, runner, executor, node_id = setup_runner
    first = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(first))
    connections = []
    runner.executor_factory = lambda node, settings: connections.append(node.ssh_user) or executor
    calls = []

    async def harden_sshd(ctx, user, config):
        calls.append((user, config, executor.verifications))

    monkeypatch.setattr(steps, '_harden_sshd', harden_sshd)
    retry = runner.create_job(node_id, {'harden': True})
    asyncio.run(runner.run_job(retry))
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'succeeded'
    assert connections == ['wgoctopus']
    assert calls == [('wgoctopus', 'PermitRootLogin no\n', 3)]
    assert executor.accounts == {'wgoctopus'}


@pytest.mark.parametrize('drift', [None, 'endpoint', 'key', 'username', 'legacy'])
def test_completed_validation_does_not_require_recovery(setup_runner, crypto, drift):
    from wgoctopus_orch.provision import validate_completed_handoff

    factory, runner, executor, node_id = setup_runner
    job = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(job))
    with factory.begin() as s:
        node = s.get(Node, node_id)
        checkpoint = s.get(ProvisionHandoff, node_id)
        checkpoint.status = 'completed'
        if drift == 'endpoint':
            node.ssh_host = 'other'
        if drift == 'username':
            node.ssh_user = 'another-valid-user'
        if drift == 'legacy':
            checkpoint.management_user = None
        if drift == 'key':
            node.ssh_public_key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode()
        snapshot = {name: getattr(node, name) for name in (
            'ssh_host', 'ssh_port', 'ssh_user', 'ssh_private_key_enc', 'ssh_public_key',
            'ssh_key_id', 'ssh_password_enc', 'mgmt_mode')}
        if drift and drift != 'legacy':
            with pytest.raises(ProvisionError, match='cannot be verified'):
                validate_completed_handoff(s, node_id, snapshot, crypto)
        else:
            validate_completed_handoff(s, node_id, snapshot, crypto)


@pytest.mark.parametrize('status', ['deferred', 'manual_action', 'completed'])
@pytest.mark.parametrize('legacy', [False, True])
@pytest.mark.parametrize('sudo_status', [0, 1])
def test_default_retry_uses_verified_management_only(setup_runner, crypto, monkeypatch, sudo_status, legacy, status):
    from types import SimpleNamespace
    from wgoctopus_orch import provision

    factory, runner, _, node_id = setup_runner
    first = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(first))
    assert runner.job_view(first)['state'] == 'succeeded'
    with factory.begin() as s:
        from wgoctopus_orch.models import ProvisionCleanupIntent

        s.get(ProvisionHandoff, node_id).status = status
        s.add(ProvisionCleanupIntent(node_id=node_id, intent_key='stale', original_host='old',
              original_port=22, bootstrap_user='old', bootstrap_fingerprint='old',
              management_user='old', management_fingerprint='old', preimage_digest='old',
              postimage_digest='old', recovery_payload_enc=None))
        if legacy:
            s.get(ProvisionHandoff, node_id).management_user = None
        node = s.get(Node, node_id)
        node.ssh_password_enc = crypto.encrypt('must-not-be-used')
        stored_public = node.ssh_public_key

    events = []
    identity = object()

    class Connection:
        async def create_process(self, command, **kwargs):
            from conftest import LockProcess
            assert command.startswith('sudo -n flock -x ')
            return LockProcess()

        async def run(self, command, **kwargs):
            events.append(command)
            return SimpleNamespace(exit_status=sudo_status)

        def close(self):
            events.append('closed')

        async def wait_closed(self):
            pass

    def load_approved(session_factory, node):
        events.append('approved')
        return identity

    async def connect_approved(session_factory, node, approved, **kwargs):
        events.append('connect')
        assert approved is identity
        assert node.ssh_user == 'wgoctopus'
        assert kwargs['client_keys'][0].export_public_key().split()[:2] == stored_public.encode().split()[:2]
        assert kwargs['password_auth'] is False
        assert kwargs['kbdint_auth'] is False
        assert kwargs['agent_path'] is None
        assert 'password' not in kwargs
        return Connection()

    async def step(ctx):
        events.append('step')

    monkeypatch.setattr(provision.ssh_identity, 'load_approved_identity', load_approved)
    monkeypatch.setattr(provision.ssh_identity, 'connect_approved', connect_approved)
    runner.executor_factory = provision.open_executor
    runner.settings = SimpleNamespace(ssh_connect_timeout=5)
    runner.steps = [Step('check', step)]
    retry = runner.create_job(node_id, {})
    asyncio.run(runner.run_job(retry))
    assert runner.job_view(retry)['state'] == ('succeeded' if sudo_status == 0 else 'failed')
    assert events == (['approved', 'connect', 'sudo -n true', 'step', 'closed'] if sudo_status == 0
                      else ['approved', 'connect', 'sudo -n true', 'closed'])


@pytest.mark.parametrize('missing', ['ssh_private_key_enc', 'ssh_public_key'])
def test_missing_handoff_key_never_falls_back_to_bootstrap(setup_runner, missing):
    factory, runner, executor, node_id = setup_runner
    first = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(first))
    with factory.begin() as s:
        assert s.get(ProvisionJob, first).state == 'succeeded'
        setattr(s.get(Node, node_id), missing, None)
    calls = []
    runner.executor_factory = lambda *args: calls.append(args) or executor
    retry = runner.create_job(node_id, {'login_user': 'root'})
    asyncio.run(runner.run_job(retry))
    with factory() as s:
        assert s.get(ProvisionJob, retry).state == 'failed'
        assert s.get(ProvisionHandoff, node_id) is not None
    assert calls == []


def test_recorded_username_drift_rejected_before_connection(setup_runner, monkeypatch):
    from wgoctopus_orch import provision

    factory, runner, _, node_id = setup_runner
    first = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(first))
    assert runner.job_view(first)['state'] == 'succeeded'
    with factory.begin() as s:
        s.get(Node, node_id).ssh_user = 'other'
    calls = []
    monkeypatch.setattr(provision.ssh_identity, 'load_approved_identity', lambda *args: calls.append(args))
    runner.executor_factory = provision.open_executor
    retry = runner.create_job(node_id, {'login_user': 'root'})
    asyncio.run(runner.run_job(retry))
    assert runner.job_view(retry)['state'] == 'failed'
    assert calls == []


def test_lock_holder_survives_management_handoff(setup_runner, monkeypatch):
    from conftest import LockProcess
    from wgoctopus_orch.provision import SshExecutor

    factory, runner, fake, node_id = setup_runner
    events = []
    holder = LockProcess()

    class Connection:
        async def create_process(self, command, **kwargs):
            assert command.startswith('flock -x ')
            return holder

        def close(self):
            events.append('bootstrap closed')
            assert holder.closed

        async def wait_closed(self):
            pass

    bootstrap = SshExecutor(Connection())
    bootstrap.bootstrap_user = fake.bootstrap_user
    bootstrap.bootstrap_public_key = fake.bootstrap_public_key
    bootstrap.bootstrap_auth_policy = fake.bootstrap_auth_policy
    bootstrap.bootstrap_auth_method = fake.bootstrap_auth_method
    bootstrap.run = fake.run

    class Management:
        async def close(self):
            events.append('management closed')

    management = Management()

    async def verify(*args):
        assert not holder.closed
        return management

    async def after_handoff(ctx):
        assert ctx.executor is management
        assert not holder.closed
        assert not events
        events.append('remote work complete')

    bootstrap.open_verified_management = verify
    runner.executor_factory = lambda *_: bootstrap
    runner.steps = [Step('management', mgmt_user), Step('after', after_handoff)]
    job = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(job))
    assert runner.job_view(job)['state'] == 'succeeded'
    assert events == ['remote work complete', 'bootstrap closed', 'management closed']
