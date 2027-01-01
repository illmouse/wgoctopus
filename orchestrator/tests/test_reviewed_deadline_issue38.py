import asyncio
from contextlib import asynccontextmanager

import pytest

from test_reviewed_binding import apply, issue, setup
from wgoctopus_orch import reviewed_apply as reviewed
from wgoctopus_orch.node_writer import node_writer


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['open', 'post', 'cleanup', 'post_and_cleanup'])
async def test_execution_deadline_releases_writer_and_burns_ticket(setup, monkeypatch, phase):
    session, _, transport, _ = setup
    ticket = await issue(setup)
    monkeypatch.setattr(reviewed, 'EXECUTION_DEADLINE_SECONDS', .03)
    original_request = transport.request
    entered = []
    never = asyncio.Event()

    @asynccontextmanager
    async def open_transport(node):
        if phase == 'open':
            entered.append('open')
            await never.wait()
        try:
            yield transport
        finally:
            if phase in ('cleanup', 'post_and_cleanup'):
                entered.append('cleanup')
                await never.wait()

    async def request(method, path, **kwargs):
        if phase in ('post', 'post_and_cleanup'):
            entered.append('post')
            await never.wait()
        return await original_request(method, path, **kwargs)

    monkeypatch.setattr(transport, 'open', open_transport)
    monkeypatch.setattr(transport, 'request', request)
    expected = reviewed.ReviewRefused if phase == 'open' else TimeoutError
    with pytest.raises(expected):
        await asyncio.wait_for(apply(setup, ticket), 1)
    assert entered
    assert ('cleanup' in entered) == (phase in ('cleanup', 'post_and_cleanup'))
    kinds = [event.kind for event in session.events]
    assert ('reconcile.review_execution_uncertain' in kinds) == (phase != 'open')
    assert 'reconcile.review_execution_completed' not in kinds
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket)
    async with asyncio.timeout(1):
        async with node_writer(session, 1):
            pass


@pytest.mark.asyncio
@pytest.mark.parametrize('phase', ['open', 'post', 'cleanup'])
async def test_external_cancellation_burns_ticket_and_records_uncertainty(setup, monkeypatch, phase):
    session, _, transport, _ = setup
    ticket = await issue(setup)
    entered = asyncio.Event()
    never = asyncio.Event()
    original_request = transport.request

    @asynccontextmanager
    async def open_transport(node):
        if phase == 'open':
            entered.set()
            await never.wait()
        try:
            yield transport
        finally:
            if phase == 'cleanup':
                entered.set()
                await never.wait()

    async def request(method, path, **kwargs):
        if phase == 'post':
            entered.set()
            await never.wait()
        return await original_request(method, path, **kwargs)

    monkeypatch.setattr(transport, 'open', open_transport)
    monkeypatch.setattr(transport, 'request', request)
    task = asyncio.create_task(apply(setup, ticket))
    await asyncio.wait_for(entered.wait(), 1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 1)
    kinds = [event.kind for event in session.events]
    assert ('reconcile.review_execution_uncertain' in kinds) == (phase != 'open')
    assert 'reconcile.review_execution_completed' not in kinds
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket)
    async with asyncio.timeout(1):
        async with node_writer(session, 1):
            pass
