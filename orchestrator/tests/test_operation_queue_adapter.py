import asyncio

import pytest

from wgoctopus_orch.db import make_engine, make_session_factory
from wgoctopus_orch.models import Base
from wgoctopus_orch.operation_manager import OperationManager
from wgoctopus_orch.operation_queue import OperationQueue


def test_fifo_parallel_cancel_and_cleanup(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'queue.db'}")
    Base.metadata.create_all(engine)

    async def scenario():
        manager = OperationManager(make_session_factory(engine))
        await manager.recover_resource('r')
        await manager.recover_resource('other')
        queue = OperationQueue(manager)
        order = []
        entered, finish = asyncio.Event(), asyncio.Event()

        async def first(ctx):
            order.append(1)
            entered.set()
            await finish.wait()

        async def work(n):
            async def execute(ctx):
                order.append(n)
            return execute

        a = asyncio.create_task(queue.run('r', first))
        await entered.wait()
        b = asyncio.create_task(queue.run('r', await work(2)))
        # Ensure registration order without relying on scheduling sleeps.
        while len(manager._registered) < 2:
            await asyncio.sleep(0)
        c = asyncio.create_task(queue.run('r', await work(3)))
        while len(manager._registered) < 3:
            await asyncio.sleep(0)
        d = await asyncio.wait_for(queue.run('other', await work(4)), 2)
        assert d.state == 'succeeded' and order == [1, 4]
        finish.set()
        assert [x.state for x in await asyncio.wait_for(asyncio.gather(a, b, c), 2)] == ['succeeded'] * 3
        assert order == [1, 4, 2, 3]
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_cancel_waiting_and_shutdown(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'cancel.db'}")
    Base.metadata.create_all(engine)

    async def scenario():
        manager = OperationManager(make_session_factory(engine))
        await manager.recover_resource('r')
        queue = OperationQueue(manager)
        entered, finish = asyncio.Event(), asyncio.Event()

        async def work(ctx):
            entered.set()
            await finish.wait()

        first = asyncio.create_task(queue.run('r', work))
        await entered.wait()
        second = asyncio.create_task(queue.run('r', work))
        while len(manager._registered) < 2:
            await asyncio.sleep(0)
        second.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(second, 2)
        finish.set()
        assert (await first).state == 'succeeded'
        await manager.shutdown()
        with pytest.raises(RuntimeError, match='shutting down'):
            await queue.run('r', work)

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_shutdown_and_cancel_wait_for_active_cleanup(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'shutdown.db'}")
    Base.metadata.create_all(engine)

    async def scenario():
        manager = OperationManager(make_session_factory(engine))
        await manager.recover_resource('r')
        queue = OperationQueue(manager)
        started, cleaning, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        calls = []

        async def work(ctx):
            calls.append('started')
            started.set()
            await ctx.wait_cancel()
            cleaning.set()
            await release.wait()
            ctx.acknowledge_cancel()

        active = asyncio.create_task(queue.run('r', work))
        await asyncio.wait_for(started.wait(), 2)
        waiting = asyncio.create_task(queue.run('r', work))
        while len(manager._registered) < 2:
            await asyncio.sleep(0)
        closing = asyncio.create_task(manager.shutdown())
        await asyncio.wait_for(cleaning.wait(), 2)
        active.cancel()
        active.cancel()
        await asyncio.sleep(0)
        assert not active.done() and not closing.done()
        release.set()
        results = await asyncio.wait_for(
            asyncio.gather(active, waiting, closing, return_exceptions=True), 3
        )
        assert isinstance(results[0], asyncio.CancelledError)
        assert isinstance(results[1], RuntimeError)
        assert 'shutting down' in str(results[1])
        assert results[2] is None
        assert calls == ['started']

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()


def test_cancel_active_waits_for_cooperative_cleanup(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'active.db'}")
    Base.metadata.create_all(engine)

    async def scenario():
        manager = OperationManager(make_session_factory(engine))
        await manager.recover_resource('r')
        queue = OperationQueue(manager)
        started, cleaning, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        order = []

        async def first(ctx):
            started.set()
            await ctx.wait_cancel()
            cleaning.set()
            await release.wait()
            order.append('cleaned')
            ctx.acknowledge_cancel()

        async def second(ctx):
            order.append('second')

        active = asyncio.create_task(queue.run('r', first))
        await asyncio.wait_for(started.wait(), 2)
        waiting = asyncio.create_task(queue.run('r', second))
        while len(manager._registered) < 2:
            await asyncio.sleep(0)
        active.cancel()
        await asyncio.wait_for(cleaning.wait(), 2)
        active.cancel()
        await asyncio.sleep(0)
        assert not active.done() and not waiting.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(active, 2)
        assert (await asyncio.wait_for(waiting, 2)).state == 'succeeded'
        assert order == ['cleaned', 'second']
        await manager.shutdown()

    try:
        asyncio.run(scenario())
    finally:
        engine.dispose()
