import asyncio

import httpx
import pytest

from test_reviewed_binding import apply, issue, setup
from wgoctopus_orch import reviewed_apply as reviewed
from wgoctopus_orch.config import Settings
from wgoctopus_orch.db import consumer_url, make_engine, make_session_factory
from wgoctopus_orch.node_writer import node_writer
from wgoctopus_orch.reconciler import Reconciler


@pytest.fixture
def production_factory(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'writer.db'}")
    factory = make_session_factory(engine)
    assert consumer_url(factory) == engine._maintenance_url
    yield factory
    engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize('first', ['review', 'reconcile'])
async def test_direct_review_and_reconcile_share_engine_lock(setup, production_factory, monkeypatch, first):
    session, _, transport, _ = setup
    session.get_bind = lambda: production_factory.kw['bind']
    ticket = await issue(setup)
    entered, release, contender_entered = asyncio.Event(), asyncio.Event(), asyncio.Event()
    reconcile = Reconciler(production_factory, lambda _: transport, Settings())
    original_request = transport.request

    async def request(method, path, **kwargs):
        if path.endswith('reviewed-execute'):
            if first == 'review':
                entered.set()
                await release.wait()
            else:
                contender_entered.set()
        return await original_request(method, path, **kwargs)

    async def push(*args):
        if first == 'reconcile':
            entered.set()
            await release.wait()
        else:
            contender_entered.set()
        return 'reconciled'

    monkeypatch.setattr(transport, 'request', request)
    monkeypatch.setattr(reconcile, '_push_one', push)
    jobs = {'review': lambda: apply(setup, ticket), 'reconcile': lambda: reconcile._one(1)}
    holder = asyncio.create_task(jobs[first]())
    waiter = None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        waiter = asyncio.create_task(jobs['reconcile' if first == 'review' else 'review']())
        # A timeout establishes that the contender cannot reach its protected operation.
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(contender_entered.wait(), .05)
        release.set()
        await asyncio.wait_for(asyncio.gather(holder, waiter), 2)
        assert contender_entered.is_set()
        assert [p for p, _ in transport.calls].count('/v1/reviewed-execute') == 1
    finally:
        release.set()
        await asyncio.gather(*(t for t in (holder, waiter) if t), return_exceptions=True)


@pytest.mark.asyncio
async def test_waiter_timeout_does_not_release_holder(production_factory):
    engine = production_factory.kw['bind']
    async with node_writer(production_factory, 1):
        with pytest.raises(asyncio.TimeoutError):
            async with asyncio.timeout(.05):
                async with node_writer(engine, 1):
                    pytest.fail('overlapping writer')
        with pytest.raises(asyncio.TimeoutError):
            async with asyncio.timeout(.05):
                async with node_writer(production_factory, 1):
                    pytest.fail('cancelled waiter released holder')
    async with asyncio.timeout(1):
        async with node_writer(engine, 1):
            pass


@pytest.mark.asyncio
async def test_review_timeout_burns_frozen_ticket(setup, production_factory, monkeypatch):
    session, _, transport, _ = setup
    session.get_bind = lambda: production_factory.kw['bind']
    ticket = await issue(setup)
    ticket['plan']['plan_id'] = 'b' * 64
    started = asyncio.Event()

    async def request(method, path, **kwargs):
        assert kwargs['json'] == {'plan_id': 'a' * 64}
        started.set()
        raise httpx.ReadTimeout('unknown remote outcome')

    monkeypatch.setattr(transport, 'request', request)
    with pytest.raises(httpx.ReadTimeout):
        await apply(setup, ticket)
    assert started.is_set()
    assert any(e.kind == 'reconcile.review_execution_uncertain' for e in session.events)
    with pytest.raises(reviewed.ReviewRefused):
        await apply(setup, ticket)
    async with asyncio.timeout(1):
        async with node_writer(production_factory, 1):
            pass


@pytest.mark.asyncio
async def test_two_supported_engines_for_same_database_do_not_share_lock(production_factory):
    other = make_engine(production_factory.kw['bind']._maintenance_url)
    other_factory = make_session_factory(other)
    assert consumer_url(other_factory) == consumer_url(production_factory)
    try:
        async with node_writer(production_factory, 1):
            async with asyncio.timeout(1):
                async with node_writer(other_factory, 1):
                    pass  # Both writers have entered for the same database and node.
    finally:
        other.dispose()


@pytest.mark.asyncio
async def test_concurrent_replay_consumed_before_first_request_finishes(setup, production_factory, monkeypatch):
    session, _, transport, _ = setup
    session.get_bind = lambda: production_factory.kw['bind']
    ticket = await issue(setup)
    started, release = asyncio.Event(), asyncio.Event()
    original_request = transport.request

    async def request(method, path, **kwargs):
        started.set()
        await release.wait()
        return await original_request(method, path, **kwargs)

    monkeypatch.setattr(transport, 'request', request)
    first = asyncio.create_task(apply(setup, ticket))
    try:
        await asyncio.wait_for(started.wait(), 2)
        with pytest.raises(reviewed.ReviewRefused):
            await asyncio.wait_for(apply(setup, ticket), 2)
    finally:
        release.set()
        await asyncio.wait_for(first, 2)
    assert [p for p, _ in transport.calls].count('/v1/reviewed-execute') == 1
