import asyncio
from concurrent.futures import ThreadPoolExecutor

import asyncssh
import pytest
from sqlalchemy.orm import sessionmaker
from test_provision_handoff import FakeExecutor, approve_fixture
from test_provision_user_install import first_install as helper_install_fixture  # noqa: F401

from wgoctopus_orch.models import Node, ProvisionCandidate, ProvisionJob
from wgoctopus_orch.provision import ProvisionError, ProvisionRunner, Step
from wgoctopus_orch.provision_steps import mgmt_user


@pytest.fixture
def candidate_setup(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    with factory.begin() as s:
        node = Node(name='candidate', ssh_host='127.0.0.1', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'), ssh_password_enc=crypto.encrypt('password'))
        s.add(node)
        s.flush()
        node_id = node.id
        approval = approve_fixture(s, node)
    executor = FakeExecutor(fail=True)
    executor.approval = approval
    runner = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: executor,
                             steps=[Step('management', mgmt_user)])
    return factory, runner, executor, node_id


def test_pending_survives_failure_and_restart(candidate_setup, crypto):
    factory, runner, executor, node_id = candidate_setup
    first = runner.create_job(node_id)
    asyncio.run(runner.run_job(first))
    with factory() as s:
        pending = s.get(ProvisionCandidate, node_id)
        private = crypto.decrypt(pending.private_key_enc)
        assert private not in pending.private_key_enc
        assert private not in str(s.get(ProvisionJob, first).options)
        assert private not in str(s.get(ProvisionJob, first).error)
        assert s.get(Node, node_id).ssh_private_key_enc is None
    restarted = ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: executor,
                               steps=[Step('management', mgmt_user)])
    assert restarted.prepare_candidate(node_id, 'wgoctopus', executor)[0] == private
    with pytest.raises(ProvisionError, match='context changed'):
        restarted.prepare_candidate(node_id, 'other', executor)
    executor.bootstrap_user = 'other'
    with pytest.raises(ProvisionError, match='context changed'):
        restarted.prepare_candidate(node_id, 'wgoctopus', executor)


def test_pending_context_change_and_identity_corruption(candidate_setup):
    factory, runner, executor, node_id = candidate_setup
    runner.prepare_candidate(node_id, 'wgoctopus', executor)
    with factory.begin() as s:
        s.get(Node, node_id).ssh_host = 'different'
    with pytest.raises(ProvisionError, match='context changed'):
        runner.prepare_candidate(node_id, 'wgoctopus', executor)
    with factory.begin() as s:
        s.get(Node, node_id).ssh_host = '127.0.0.1'
        s.get(ProvisionCandidate, node_id).fingerprint = 'incorrect'
    with pytest.raises(ProvisionError, match='inconsistent'):
        runner.prepare_candidate(node_id, 'wgoctopus', executor)


def test_concurrent_candidates_are_identical(candidate_setup):
    _, runner, executor, node_id = candidate_setup
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: runner.prepare_candidate(node_id, 'wgoctopus', executor), range(2)))
    assert results[0] == results[1]


def test_database_failure_prevents_remote_commands(candidate_setup, monkeypatch):
    factory, runner, executor, node_id = candidate_setup
    job = runner.create_job(node_id)
    def fail(*args):
        raise RuntimeError('database unavailable')
    monkeypatch.setattr(runner, 'prepare_candidate', fail)
    asyncio.run(runner.run_job(job))
    assert executor.commands == []
    with factory() as s:
        assert s.get(ProvisionJob, job).state == 'failed'
        assert s.get(ProvisionCandidate, node_id) is None


def test_promotion_failure_preserves_candidate_and_checkpoint(candidate_setup, crypto):
    from sqlalchemy import event

    from wgoctopus_orch.models import ProvisionHandoff

    factory, runner, executor, node_id = candidate_setup
    executor.fail = False
    with factory.begin() as s:
        s.add(ProvisionHandoff(node_id=node_id, bootstrap_user='root',
                               bootstrap_public_key='original', status='deferred'))
    job = runner.create_job(node_id)

    def fail_update(mapper, connection, target):
        raise RuntimeError('promotion failed')

    event.listen(Node, 'before_update', fail_update)
    try:
        asyncio.run(runner.run_job(job))
    finally:
        event.remove(Node, 'before_update', fail_update)
    with factory() as s:
        node = s.get(Node, node_id)
        pending = s.get(ProvisionCandidate, node_id)
        checkpoint = s.get(ProvisionHandoff, node_id)
        assert (node.ssh_user, node.ssh_private_key_enc) == ('root', None)
        assert crypto.decrypt(node.ssh_password_enc) == 'password'
        assert pending is not None and crypto.decrypt(pending.private_key_enc)
        assert (checkpoint.bootstrap_user, checkpoint.bootstrap_public_key, checkpoint.status) == (
            'root', 'original', 'deferred')
        assert s.get(ProvisionJob, job).state == 'failed'
    assert executor.verifications == 1


def test_candidate_is_committed_before_prerequisite_commands(candidate_setup):
    factory, runner, executor, node_id = candidate_setup

    async def prerequisite(ctx):
        with factory() as s:
            assert s.get(ProvisionCandidate, node_id) is not None
        await ctx.executor.run('prerequisite mutation')

    runner.steps.insert(0, Step('prerequisite', prerequisite))
    job = runner.create_job(node_id)
    asyncio.run(runner.run_job(job))
    assert executor.commands[0] == 'prerequisite mutation'


def test_cross_job_retry_uses_real_pending_journal(candidate_setup, helper_install_fixture, monkeypatch, crypto, caplog):  # noqa: F811
    import hashlib
    import json
    import shlex

    from wgoctopus_orch.provision import ExecResult

    factory, _, fixture_executor, node_id = candidate_setup
    helper, parent, commands = helper_install_fixture
    publish = helper.publish_state
    keys = []
    verified = []

    def interrupted(directory, name, record):
        if record['phase'] == 'handoff':
            raise OSError('interrupted before handoff')
        publish(directory, name, record)

    class HelperExecutor(FakeExecutor):
        async def run(self, cmd, **kwargs):
            if cmd.startswith('python3 -c '):
                keys.append(kwargs['stdin'])
                helper.create(shlex.split(cmd)[-1], kwargs['stdin'])
            return ExecResult(0, '', '')

        async def verify_management(self, node, settings):
            with factory() as s:
                assert s.get(Node, node_id).ssh_private_key_enc is None
                assert s.get(ProvisionCandidate, node_id) is not None
            verified.append(crypto.decrypt(node.ssh_private_key_enc))

    def runner():
        executor = HelperExecutor()
        executor.approval = fixture_executor.approval
        return ProvisionRunner(factory, crypto, crypto, executor_factory=lambda *_: executor,
                               steps=[Step('management', mgmt_user)])

    monkeypatch.setattr(helper, 'publish_state', interrupted)
    first_runner = runner()
    first = first_runner.create_job(node_id)
    asyncio.run(first_runner.run_job(first))
    with factory() as s:
        candidate = s.get(ProvisionCandidate, node_id)
        private = crypto.decrypt(candidate.private_key_enc)
        public, fingerprint = candidate.public_key, candidate.fingerprint
        assert s.get(ProvisionJob, first).state == 'failed'
        assert s.get(Node, node_id).ssh_private_key_enc is None
        assert s.get(Node, node_id).ssh_user == 'root'
    journal_path = parent.parent / 'state/wgoctopus.json'
    journal = json.loads(journal_path.read_text())
    assert journal['phase'] == 'pending'
    assert journal['fingerprint'] == hashlib.sha256(keys[0]).hexdigest()
    assert list((parent / 'wgoctopus').iterdir()) == []

    monkeypatch.setattr(helper, 'publish_state', publish)
    second_runner = runner()
    second = second_runner.create_job(node_id)
    asyncio.run(second_runner.run_job(second))
    with factory() as s:
        node = s.get(Node, node_id)
        assert s.get(ProvisionJob, second).state == 'succeeded'
        assert crypto.decrypt(node.ssh_private_key_enc) == private
        assert node.ssh_user == 'wgoctopus'
        assert s.get(ProvisionCandidate, node_id) is None
        assert all(private not in str(s.get(ProvisionJob, job).error)
                   and private not in str(s.get(ProvisionJob, job).options) for job in (first, second))
    assert keys[0] == keys[1]
    assert public.encode() in keys[0]
    assert asyncssh.import_private_key(private).get_fingerprint() == fingerprint
    assert verified == [private]
    assert (parent / 'wgoctopus/.ssh/authorized_keys').read_bytes() == keys[0]
    assert json.loads(journal_path.read_text())['phase'] == 'handoff'
    assert sum(c[0] == 'useradd' and c[1] != '-D' for c in commands) == 1
    assert sum(c[0] == 'usermod' for c in commands) == 1
    assert private not in caplog.text
