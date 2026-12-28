import asyncio
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from wgoctopus_orch import key_rotation
from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, Node, Operation
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch.operation_queue import OperationQueue
from wgoctopus_orch.provision import ProvisionRunner


@pytest.mark.parametrize('first', ['provision', 'rotation'])
def test_rotation_and_provision_share_fifo(tmp_path, monkeypatch, first):
    engine = make_engine(f"sqlite:///{tmp_path / 'queue.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    with sessions.begin() as s:
        node = Node(name='node', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    ssh_private_key_enc='encrypted', agent_token_enc='token')
        s.add(node)
        s.flush()
        node_id = node.id

    async def scenario():
        manager = OperationManager(sessions)
        await manager.recover_resource(f'node:{node_id}')
        runner = ProvisionRunner(sessions, None, None, steps=[], operation_manager=manager)
        entered, release = asyncio.Event(), asyncio.Event()
        order = []

        async def work(name):
            order.append(name)
            if name == first:
                entered.set()
                await release.wait()

        async def provision(job_id):
            await work('provision')

        async def rotation(node_id, settings, crypto, factory, *, actor):
            await work('rotation')
            return {'node_id': node_id, 'status': 'rotated',
                    'rotated_at': datetime(2026, 1, 1, tzinfo=timezone.utc)}

        monkeypatch.setattr(runner, 'run_job_checked', provision)
        monkeypatch.setattr(key_rotation, 'rotate_node_ssh_key', rotation)
        queue = OperationQueue(manager)
        def start(name):
            if name == 'provision':
                return asyncio.create_task(runner._run_queued(1, node_id))
            return asyncio.create_task(key_rotation.rotate_node_ssh_key_queued(
                node_id, None, None, sessions, queue, actor='api'))

        a = start(first)
        await asyncio.wait_for(entered.wait(), 3)
        b = start('rotation' if first == 'provision' else 'provision')
        async def registered():
            while len(manager._registered) < 2:
                await asyncio.sleep(.001)
        await asyncio.wait_for(registered(), 3)
        assert order == [first]
        release.set()
        results = await asyncio.wait_for(asyncio.gather(a, b), 3)
        assert order == [first, 'rotation' if first == 'provision' else 'provision']
        value = results[1] if first == 'provision' else results[0]
        assert value['rotated_at'] == '2026-01-01T00:00:00+00:00'
        with sessions() as s:
            assert list(s.scalars(select(Operation.state))) == ['succeeded', 'succeeded']
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_rotation_failure_is_failed_operation(tmp_path, monkeypatch):
    engine = make_engine(f"sqlite:///{tmp_path / 'failure.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)

    async def fail(*args, **kwargs):
        raise key_rotation.KeyRotationError('not_found')

    monkeypatch.setattr(key_rotation, 'rotate_node_ssh_key', fail)

    async def scenario():
        manager = OperationManager(sessions)
        await manager.recover_resource('node:1')
        with pytest.raises(key_rotation.KeyRotationError, match='not_found'):
            await key_rotation.rotate_node_ssh_key_queued(1, None, None, sessions, OperationQueue(manager))
        with sessions() as s:
            assert s.scalar(select(Operation.state)) == 'failed'
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
