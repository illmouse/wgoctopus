import asyncio

import pytest

from wgoctopus_orch.provision_cleanup_transport import CleanupTransport


class Client:
    def __init__(self, status='unprepared'):
        self.current = status
        self.calls = []
        self.prepare_error = None
        self.apply_errors = []

    async def status(self, plan):
        self.calls.append('status')
        return self.current

    async def prepare(self, plan):
        self.calls.append('prepare')
        self.current = 'preimage'
        if self.prepare_error:
            raise self.prepare_error

    async def confirm(self, plan):
        self.calls.append('confirm')
        if self.apply_errors:
            error, _ = self.apply_errors.pop(0)
            raise error
        if self.current != 'postimage':
            raise ValueError('postimage no longer present')

    async def apply(self, plan):
        self.calls.append('apply')
        if self.apply_errors:
            error, mutate = self.apply_errors.pop(0)
            if mutate:
                self.current = 'postimage'
            raise error
        self.current = 'postimage'


async def apply(client):
    transport = CleanupTransport(None, None, None, None, None)
    transport.client = client
    transport.plan = object()
    await transport.apply(None, None, None, None, None)


@pytest.mark.asyncio
async def test_lost_prepare_response_reconciles_bound_journal():
    client = Client()
    client.prepare_error = ConnectionError('lost prepare response')
    await apply(client)
    assert client.calls == ['status', 'prepare', 'status', 'apply']


@pytest.mark.asyncio
async def test_lost_apply_response_requires_durability_confirmation():
    client = Client('preimage')
    client.apply_errors = [(TimeoutError('lost response'), True)]
    await apply(client)
    assert client.calls == ['status', 'apply', 'status', 'confirm']


@pytest.mark.asyncio
async def test_existing_postimage_requires_durability_confirmation():
    client = Client('postimage')
    await apply(client)
    assert client.calls == ['status', 'confirm']


@pytest.mark.asyncio
async def test_preimage_after_apply_error_is_not_reapplied():
    client = Client('preimage')
    client.apply_errors = [(ConnectionError('failed'), False)]
    with pytest.raises(ConnectionError):
        await apply(client)
    assert client.calls == ['status', 'apply', 'status']


@pytest.mark.asyncio
async def test_failed_durability_confirmation_never_succeeds():
    client = Client('preimage')
    client.apply_errors = [(TimeoutError('lost'), True), (OSError('fsync failed'), False)]
    with pytest.raises(OSError, match='fsync failed'):
        await apply(client)
    assert client.calls == ['status', 'apply', 'status', 'confirm']


@pytest.mark.asyncio
async def test_cancelled_apply_is_not_reconciled():
    client = Client('preimage')
    client.apply_errors = [(asyncio.CancelledError(), True)]
    with pytest.raises(asyncio.CancelledError):
        await apply(client)
    assert client.calls == ['status', 'apply']


@pytest.mark.asyncio
async def test_status_unavailable_after_apply_preserves_uncertainty():
    client = Client('preimage')
    client.apply_errors = [(TimeoutError('lost'), True)]
    original_status = client.status

    async def status(plan):
        if client.calls:
            raise ConnectionError('status unavailable')
        return await original_status(plan)

    client.status = status
    with pytest.raises(ConnectionError, match='status unavailable'):
        await apply(client)
    assert client.calls == ['status', 'apply']


@pytest.mark.asyncio
async def test_postimage_changed_before_confirmation_is_not_mutated():
    client = Client('postimage')
    original_status = client.status

    async def status(plan):
        result = await original_status(plan)
        client.current = 'preimage'
        return result

    client.status = status
    with pytest.raises(ValueError, match='postimage no longer present'):
        await apply(client)
    assert client.calls == ['status', 'confirm']
    assert client.current == 'preimage'
