import asyncio

import pytest
from sqlalchemy import select

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base, Node, Operation, ProvisionJob
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch.operation_queue import OperationQueue
from wgoctopus_orch.provision import ProvisionRunner, Step


@pytest.mark.parametrize('cancel', [False, True])
def test_auto_provision_waits_for_shared_node_queue(tmp_path, crypto, cancel):
    engine = make_engine(f"sqlite:///{tmp_path / 'provision.db'}")
    Base.metadata.create_all(engine)
    sessions = make_session_factory(engine)
    with sessions.begin() as s:
        node = Node(name='queued', ssh_host='host', ssh_user='root', mgmt_mode='push',
                    agent_token_enc=crypto.encrypt('token'), provision_options={'auto': True})
        s.add(node)
        s.flush()
        node_id = node.id

    async def scenario():
        manager = OperationManager(sessions)
        resource = f'node:{node_id}'
        await manager.recover_resource(resource)
        entered, release = asyncio.Event(), asyncio.Event()
        order = []

        async def blocker(ctx):
            order.append('blocker')
            entered.set()
            await release.wait()

        class Executor:
            async def close(self):
                pass

        async def step(ctx):
            order.append('provision')

        runner = ProvisionRunner(sessions, crypto, crypto, executor_factory=lambda *_: Executor(),
                                 steps=[Step('test', step)], operation_manager=manager)
        first = asyncio.create_task(OperationQueue(manager).run(resource, blocker))
        await asyncio.wait_for(entered.wait(), 3)
        job_id, = runner.auto_provision()
        task = runner._tasks[job_id]
        async def registered():
            while len(manager._registered) < 2:
                await asyncio.sleep(.001)
        await asyncio.wait_for(registered(), 3)
        assert order == ['blocker']
        if cancel:
            assert runner.cancel(job_id)
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 3)
        release.set()
        assert (await asyncio.wait_for(first, 3)).state == 'succeeded'
        if not cancel:
            assert (await asyncio.wait_for(task, 3)).state == 'succeeded'
        await asyncio.sleep(0)
        with sessions() as s:
            assert s.get(ProvisionJob, job_id).state == ('cancelled' if cancel else 'succeeded')
            assert sorted(s.scalars(select(Operation.state)).all()) == (
                ['cancelled', 'succeeded'] if cancel else ['succeeded', 'succeeded'])
        assert order == (['blocker'] if cancel else ['blocker', 'provision'])
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
