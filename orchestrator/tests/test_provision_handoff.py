import asyncio
import shlex

import asyncssh
import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import (
    Node,
    NodeIdentity,
    ProvisionCandidate,
    ProvisionHandoff,
    ProvisionJob,
)
from wgoctopus_orch.provision import ExecResult, ProvisionError, ProvisionRunner, Step
from wgoctopus_orch.provision_steps import harden, mgmt_user
from wgoctopus_orch.ssh_identity import ApprovedIdentitySnapshot


def approve_fixture(session, node):
    key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip()
    session.add(NodeIdentity(node_id=node.id, revision=1, trusted_host=node.ssh_host,
                             trusted_port=node.ssh_port, trusted_key=key,
                             observed_host=node.ssh_host, observed_port=node.ssh_port, observed_key=key))
    return ApprovedIdentitySnapshot(node.id, node.ssh_host, node.ssh_host, node.ssh_port, key, 1)


class FakeExecutor:
    bootstrap_user = 'root'
    bootstrap_auth_policy = 'keyonly'
    bootstrap_auth_method = 'publickey'
    bootstrap_public_key = 'ssh-ed25519 bootstrap-key'

    def __init__(self, fail=False):
        self.fail = fail
        self.commands = []
        self.accounts = set()
        self.verifications = 0

    async def run(self, cmd, **kwargs):
        self.commands.append(cmd)
        if cmd.startswith("getent passwd "):
            name = shlex.split(cmd)[2]
            if name in self.accounts:
                return ExecResult(0, f"{name}:x:1000:1000::/home/{name}:/bin/bash\n", "")
            return ExecResult(2, "", "")
        if cmd.startswith("python3 -c "):
            name = shlex.split(cmd)[-1]
            if name in self.accounts:
                raise ProvisionError("journal mismatch or nonretryable phase")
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
        node = Node(name='handoff', ssh_host='127.0.0.1', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('agent-token'), ssh_password_enc=crypto.encrypt('password'))
        s.add(node)
        s.flush()
        node_id = node.id
        approval = approve_fixture(s, node)
    executor = FakeExecutor()
    executor.approval = approval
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
            'root', 'ssh-ed25519 bootstrap-key', 'deferred')
        assert s.get(ProvisionJob, job).state == 'succeeded'
        assert private not in str(s.get(ProvisionJob, job).options)
    assert executor.accounts == {"wgoctopus"}


@pytest.mark.parametrize('change', ['revision', 'trusted_key', 'observed_key', 'host', 'port'])
def test_identity_change_after_verification_preserves_handoff(setup_runner, change):
    factory, runner, executor, node_id = setup_runner
    with factory.begin() as s:
        s.add(ProvisionHandoff(node_id=node_id, bootstrap_user='original', status='deferred'))
    original_verify = executor.verify_management

    async def verify_then_change(node, settings):
        await original_verify(node, settings)
        with factory.begin() as s:
            row = s.get(Node, node_id)
            identity = s.get(NodeIdentity, node_id)
            if change == 'revision':
                identity.revision += 1
            elif change in ('trusted_key', 'observed_key'):
                setattr(identity, change, asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip())
            elif change == 'host':
                row.ssh_host = '127.0.0.2'
            else:
                row.ssh_port = 2222

    executor.verify_management = verify_then_change
    job = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        row = s.get(Node, node_id)
        identity = s.get(NodeIdentity, node_id)
        assert (row.ssh_user, row.ssh_private_key_enc, row.ssh_public_key) == ('root', None, None)
        assert row.ssh_password_enc is not None
        assert s.get(ProvisionCandidate, node_id) is not None
        assert s.get(ProvisionHandoff, node_id).bootstrap_user == 'original'
        assert s.get(ProvisionJob, job).state == 'failed'
        assert 'approved node identity changed before handoff' in s.get(ProvisionJob, job).error
        if change == 'revision':
            assert identity.revision == 2
        elif change in ('trusted_key', 'observed_key'):
            assert getattr(identity, change) != executor.approval.public_key
        elif change == 'host':
            assert row.ssh_host == '127.0.0.2'
        else:
            assert row.ssh_port == 2222


def test_handoff_requires_explicit_approval(setup_runner):
    factory, runner, executor, node_id = setup_runner
    executor.approval = None
    job = runner.create_job(node_id, {'harden': False})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'failed'
        assert 'approved node identity is required' in s.get(ProvisionJob, job).error
        assert s.get(Node, node_id).ssh_user == 'root'
        assert s.get(ProvisionCandidate, node_id) is not None


def test_new_job_rejects_existing_account_and_preserves_checkpoint(setup_runner, crypto):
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
            'root', 'ssh-ed25519 bootstrap-key', 'deferred')
        assert s.get(ProvisionJob, retry).state == 'failed'
        assert 'nonretryable phase' in s.get(ProvisionJob, retry).error
        assert crypto.decrypt(s.get(Node, node_id).ssh_private_key_enc) == private
    assert len(executor.commands[command_count:]) == 1 and executor.commands[command_count].startswith("python3 -c ")
    assert executor.verifications == 1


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


@pytest.mark.parametrize('options', [{}, {'harden': True}, {'harden': False}])
def test_manual_handoff_retry_does_not_dispatch_installer(setup_runner, options):
    factory, runner, executor, node_id = setup_runner
    executor.bootstrap_auth_method = 'password'
    job = runner.create_job(node_id, {})
    asyncio.run(runner.run_job(job))
    with factory() as s:
        checkpoint = s.get(ProvisionHandoff, node_id)
        node = s.get(Node, node_id)
        assert checkpoint.status == 'manual_action'
        handoff = (checkpoint.bootstrap_user, checkpoint.bootstrap_public_key,
                   checkpoint.bootstrap_auth_method, checkpoint.status, checkpoint.original_host,
                   checkpoint.original_port, checkpoint.harden_opt_in)
        credentials = (node.ssh_user, node.ssh_private_key_enc, node.ssh_public_key, node.ssh_password_enc)
    commands = list(executor.commands)
    verifications = executor.verifications

    def reject_connection(*_args):
        pytest.fail('manual handoff retry opened an executor')

    runner.executor_factory = reject_connection
    retry = runner.create_job(node_id, options)
    asyncio.run(runner.run_job(retry))
    with factory() as s:
        checkpoint = s.get(ProvisionHandoff, node_id)
        node = s.get(Node, node_id)
        assert (checkpoint.bootstrap_user, checkpoint.bootstrap_public_key,
                checkpoint.bootstrap_auth_method, checkpoint.status, checkpoint.original_host,
                checkpoint.original_port, checkpoint.harden_opt_in) == handoff
        assert (node.ssh_user, node.ssh_private_key_enc, node.ssh_public_key, node.ssh_password_enc) == credentials
        assert s.get(ProvisionCandidate, node_id) is None
        result = s.get(ProvisionJob, retry)
        assert result.state == 'failed'
        assert 'manual reconciliation required' in result.error
    assert executor.commands == commands
    assert executor.verifications == verifications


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
            'root', 'ssh-ed25519 bootstrap-key', 'pending')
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
            '127.0.0.1', 22, consent)
