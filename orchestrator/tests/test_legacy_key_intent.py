import asyncio
import subprocess
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Node, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision import ExecResult, ProvisionError
from wgoctopus_orch.provision_legacy_recovery import reconcile


@pytest.fixture
def recovery(tmp_path, session, monkeypatch):
    from wgoctopus_orch import provision_legacy_key_intent as intent_module
    from wgoctopus_orch import provision_legacy_recovery as recovery_module

    monkeypatch.setattr(intent_module, 'AGENT_DIR', str(tmp_path))
    monkeypatch.setattr(recovery_module, 'AGENT_DIR', str(tmp_path))
    node = Node(name='intent-node', ssh_host='host', ssh_user='root',
                mgmt_mode='pull', agent_token_enc='token')
    session.add(node)
    session.flush()
    node_id = node.id
    session.commit()
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    options = {'legacy_recovery_job_id': 123}

    def job():
        with factory.begin() as db:
            row = ProvisionJob(node_id=node_id, state='running', run_kind='legacy_recovery',
                               options=options, checkpoint_context='same-context')
            db.add(row)
            db.flush()
            db.add(ProvisionStep(job_id=row.id, seq=0, name='node key', state='running'))
            return row.id

    class Executor:
        def __init__(self):
            self.commands = []
            self.cut = None

        async def run(self, command, **kwargs):
            self.commands.append(command)
            if self.cut and 'flock -x 9' in command:
                boundary = self.cut
                self.cut = None
                if boundary == 'before':
                    raise ConnectionError('lost before remote execution')
                if boundary != 'response':
                    command = command.replace(boundary, 'exit 1\n' + boundary, 1)
                result = await asyncio.to_thread(subprocess.run, command, shell=True, text=True, capture_output=True, check=False)
                if boundary == 'response':
                    assert result.returncode == 0, result.stderr
                    raise ConnectionError('lost response')
                return ExecResult(result.returncode, result.stdout, result.stderr)
            result = await asyncio.to_thread(subprocess.run, command, shell=True, text=True, capture_output=True, check=False)
            return ExecResult(result.returncode, result.stdout, result.stderr)

    executor = Executor()
    ctx = SimpleNamespace(node=SimpleNamespace(id=node_id, mgmt_mode='pull', pull_public_key=None),
                          options=options, session_factory=factory, executor=executor,
                          extra={}, log=lambda _: None)
    return tmp_path, factory, job, ctx


@pytest.mark.asyncio
async def test_unproven_key_recovery_never_starts_remote_creation(recovery):
    path, factory, job, ctx = recovery
    job_id = job()
    with pytest.raises(ProvisionError, match='cannot establish node key ownership'):
        await reconcile(ctx, 'node key', 'skipped')
    assert ctx.executor.commands == []
    assert not (path / 'nodekey').exists()
    assert not (path / 'nodekey.pub').exists()
    with factory() as db:
        assert db.query(ProvisionStep).filter_by(job_id=job_id).one().outputs is None


@pytest.mark.asyncio
async def test_unowned_existing_key_is_never_replaced(recovery):
    path, _factory, job, ctx = recovery
    job()
    (path / 'nodekey').write_text('unowned secret')
    with pytest.raises(ProvisionError, match='node key ownership'):
        await reconcile(ctx, 'node key', 'skipped')
    assert (path / 'nodekey').read_text() == 'unowned secret'
    assert ctx.executor.commands == []


def test_key_intent_is_durable_and_context_bound(recovery):
    from wgoctopus_orch.node_fence import acquire_node_fence
    from wgoctopus_orch.provision_legacy_key_intent import key_creation_intent

    _path, factory, job, ctx = recovery
    first = job()
    ctx.legacy_mutation_job_id = first
    ctx.legacy_mutation_fence = acquire_node_fence(factory.kw['bind'], str(ctx.node.id), str(uuid4()))
    intent = key_creation_intent(ctx)
    assert len(intent) == 64
    assert key_creation_intent(ctx) == intent
    with factory.begin() as db:
        step = db.query(ProvisionStep).filter_by(job_id=first).one()
        assert step.outputs == {'legacy_key_intent': intent}
        db.get(ProvisionJob, first).state = 'failed'
    second = job()
    ctx.legacy_mutation_job_id = second
    with factory.begin() as db:
        db.get(ProvisionJob, second).checkpoint_context = 'changed'
    with pytest.raises(ProvisionError, match='context changed'):
        key_creation_intent(ctx)
    assert ctx.executor.commands == []


def test_key_intent_rejects_conflicting_older_history(recovery):
    from wgoctopus_orch.node_fence import acquire_node_fence
    from wgoctopus_orch.provision_legacy_key_intent import key_creation_intent

    _path, factory, job, ctx = recovery
    older, newer, current = job(), job(), job()
    with factory.begin() as db:
        for job_id, intent in ((older, 'a' * 64), (newer, 'b' * 64)):
            db.get(ProvisionJob, job_id).state = 'failed'
            db.query(ProvisionStep).filter_by(job_id=job_id).one().outputs = {
                'legacy_key_intent': intent,
            }
    ctx.legacy_mutation_job_id = current
    ctx.legacy_mutation_fence = acquire_node_fence(factory.kw['bind'], str(ctx.node.id), str(uuid4()))
    with pytest.raises(ProvisionError, match='conflicting legacy recovery key intents'):
        key_creation_intent(ctx)
    with factory() as db:
        assert db.query(ProvisionStep).filter_by(job_id=current).one().outputs is None
    assert ctx.executor.commands == []


def test_key_intent_requires_live_matching_fence(recovery):
    from sqlalchemy import text
    from wgoctopus_orch.node_fence import acquire_node_fence
    from wgoctopus_orch.provision_legacy_key_intent import key_creation_intent

    _path, factory, job, ctx = recovery
    job_id = job()
    ctx.legacy_mutation_job_id = job_id
    with pytest.raises(ProvisionError, match='matching node fence'):
        key_creation_intent(ctx)
    ctx.legacy_mutation_fence = acquire_node_fence(factory.kw['bind'], str(ctx.node.id), str(uuid4()))
    ctx.legacy_mutation_job_id = job_id + 1
    with pytest.raises(ProvisionError, match='one running job'):
        key_creation_intent(ctx)
    ctx.legacy_mutation_job_id = job_id
    with factory.begin() as db:
        db.execute(text("UPDATE node_operation_fence SET expires_at = '2000-01-01 00:00:00'"))
    with pytest.raises(ProvisionError, match='no longer live'):
        key_creation_intent(ctx)
    with factory() as db:
        assert db.query(ProvisionStep).filter_by(job_id=job_id).one().outputs is None


@pytest.mark.parametrize('field', [
    'legacy_mutation_intent', 'legacy_mutation_context', 'legacy_mutation_result',
])
def test_key_intent_rejects_ambiguous_mutation_journal(recovery, field):
    from wgoctopus_orch.node_fence import acquire_node_fence
    from wgoctopus_orch.provision_legacy_key_intent import key_creation_intent

    _path, factory, job, ctx = recovery
    job_id = job()
    ctx.legacy_mutation_job_id = job_id
    ctx.legacy_mutation_fence = acquire_node_fence(factory.kw['bind'], str(ctx.node.id), str(uuid4()))
    with factory.begin() as db:
        db.query(ProvisionStep).filter_by(job_id=job_id).one().outputs = {field: 'unverified'}
    with pytest.raises(ProvisionError, match='outcome is ambiguous'):
        key_creation_intent(ctx)
    with factory() as db:
        assert db.query(ProvisionStep).filter_by(job_id=job_id).one().outputs == {field: 'unverified'}
    assert ctx.executor.commands == []


@pytest.mark.parametrize('state', ['queued', 'running'])
def test_key_intent_rejects_other_active_job(recovery, state):
    from wgoctopus_orch.node_fence import acquire_node_fence
    from wgoctopus_orch.provision_legacy_key_intent import key_creation_intent

    _path, factory, job, ctx = recovery
    job_id = job()
    ctx.legacy_mutation_job_id = job_id
    ctx.legacy_mutation_fence = acquire_node_fence(factory.kw['bind'], str(ctx.node.id), str(uuid4()))
    with factory.begin() as db:
        db.add(ProvisionJob(node_id=ctx.node.id, state=state, run_kind='provision', options={}))
    with pytest.raises(ProvisionError, match='one running job'):
        key_creation_intent(ctx)
    with factory() as db:
        assert db.query(ProvisionStep).filter_by(job_id=job_id).one().outputs is None
    assert ctx.executor.commands == []


@pytest.mark.asyncio
async def test_no_remote_mutation_without_durable_intent(recovery, monkeypatch):
    from wgoctopus_orch import provision_legacy_mutation
    from wgoctopus_orch.provision_legacy_key_intent import create_intended_key

    _path, _factory, job, ctx = recovery
    job()

    def fail(*_args):
        raise ProvisionError('database unavailable')

    monkeypatch.setattr(provision_legacy_mutation, 'reserve_legacy_mutation', fail)
    with pytest.raises(ProvisionError, match='database unavailable'):
        await create_intended_key(ctx, 'a' * 64)
    assert ctx.executor.commands == []


@pytest.mark.asyncio
@pytest.mark.parametrize('missing', ['nodekey', 'nodekey.pub'])
async def test_incomplete_key_pair_fails_closed(recovery, missing):
    path, _factory, job, ctx = recovery
    job()
    ctx.node.pull_public_key = 'ssh-ed25519 AAAA'
    existing = 'nodekey.pub' if missing == 'nodekey' else 'nodekey'
    (path / existing).write_text('existing')
    with pytest.raises(ProvisionError, match='node private key'):
        await reconcile(ctx, 'node key', 'skipped')
    assert not (path / missing).exists()
    assert (path / existing).read_text() == 'existing'
    assert len(ctx.executor.commands) == 1
    assert 'ssh-keygen -y' in ctx.executor.commands[0]


@pytest.mark.asyncio
async def test_lost_verification_response_does_not_create_key(recovery):
    path, _factory, job, ctx = recovery
    job()
    ctx.node.pull_public_key = 'ssh-ed25519 AAAA'

    async def lose_verification(command, **kwargs):
        assert 'ssh-keygen -y' in command
        raise ConnectionError('verification response lost')

    ctx.executor.run = lose_verification
    with pytest.raises(ConnectionError, match='verification response lost'):
        await reconcile(ctx, 'node key', 'skipped')
    assert not (path / 'nodekey').exists()
    assert ctx.extra == {}


@pytest.mark.asyncio
async def test_same_running_job_cannot_create_unproven_key_on_retry(recovery):
    path, factory, job, ctx = recovery
    job_id = job()
    for _ in range(2):
        with pytest.raises(ProvisionError, match='node key ownership'):
            await reconcile(ctx, 'node key', 'skipped')
    with factory() as db:
        assert db.query(ProvisionStep).filter_by(job_id=job_id).one().outputs is None
    assert ctx.executor.commands == []
    assert not (path / 'nodekey').exists()


@pytest.mark.asyncio
async def test_completed_key_output_with_changed_context_fails_closed(recovery):
    _path, factory, job, ctx = recovery
    first = job()
    with factory.begin() as db:
        db.get(ProvisionJob, first).state = 'failed'
        step = db.query(ProvisionStep).filter_by(job_id=first).one()
        step.state = 'ok'
        step.outputs = {'pull_public_key': 'ssh-ed25519 AAAA'}
    second = job()
    with factory.begin() as db:
        db.get(ProvisionJob, second).checkpoint_context = 'changed'
    with pytest.raises(ProvisionError, match='key context changed'):
        await reconcile(ctx, 'node key', 'skipped')
    assert ctx.executor.commands == []
