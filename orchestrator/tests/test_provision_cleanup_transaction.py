import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

from wgoctopus_orch.provision_bootstrap_cleanup import CleanupRefused
from wgoctopus_orch.provision_cleanup_transaction import (
    ManualRecoveryRequired,
    retire_bootstrap_key,
)


class Transport:
    def __init__(self, fail=None):
        self.fail = fail
        self.calls = []
        self.content = b'before'
        self.intent = None

    @asynccontextmanager
    async def locked(self, node_id):
        self.calls.append('lock')
        yield self

    async def prepare(self):
        self.calls.append('prepare')
        return SimpleNamespace(content=self.content, bootstrap_key=b'a', management_key=b'b')

    async def record_intent(self, snapshot, pre, post):
        self.calls.append('intent')
        if self.fail == 'commit':
            raise RuntimeError('commit failed')
        self.intent = 'intent'
        return self.intent

    async def recheck(self, snapshot, intent):
        self.calls.append('recheck')
        if self.fail == 'context':
            raise CleanupRefused('changed')

    async def apply(self, snapshot, intent, pre, postimage, post):
        self.calls.append('apply')
        self.content = postimage
        if self.fail == 'timeout':
            raise TimeoutError('response lost after mutation')
        if self.fail == 'disconnect':
            raise ConnectionError('journal status unavailable')
        if self.fail == 'cancel':
            raise asyncio.CancelledError()

    async def verify_management(self, snapshot):
        self.calls.append('verify')
        if self.fail in ('verify', 'drift'):
            raise RuntimeError('verification failed')

    async def rollback(self, snapshot, intent, pre, post):
        self.calls.append('rollback')
        if self.fail == 'drift':
            raise CleanupRefused('foreign change')
        self.content = snapshot.content

    async def completed(self, snapshot, intent, post):
        self.calls.append('completed')


@pytest.fixture(autouse=True)
def planner(monkeypatch):
    monkeypatch.setattr(
        'wgoctopus_orch.provision_cleanup_transaction.plan_key_removal',
        lambda content, bootstrap, management: (b'after', None),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize('harden', [None, False])
async def test_skip(harden):
    transport = Transport()
    assert await retire_bootstrap_key(transport, 1, harden=harden) == 'skipped'
    assert not transport.calls


@pytest.mark.asyncio
async def test_success():
    transport = Transport()
    assert await retire_bootstrap_key(transport, 1, harden=True) == 'completed'
    assert transport.calls == ['lock', 'prepare', 'intent', 'recheck', 'apply', 'verify', 'completed']


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', ['commit', 'context'])
async def test_failure_before_apply(failure):
    transport = Transport(failure)
    with pytest.raises((RuntimeError, CleanupRefused)):
        await retire_bootstrap_key(transport, 1, harden=True)
    assert 'apply' not in transport.calls
    assert transport.content == b'before'


@pytest.mark.asyncio
async def test_verify_failure_preserves_intent():
    transport = Transport('verify')
    with pytest.raises(CleanupRefused, match='preserve intent and journal'):
        await retire_bootstrap_key(transport, 1, harden=True)
    assert transport.content == b'after'
    assert 'rollback' not in transport.calls
    assert 'completed' not in transport.calls


@pytest.mark.asyncio
async def test_rollback_drift_requires_manual_action():
    transport = Transport('drift')
    with pytest.raises(ManualRecoveryRequired):
        await retire_bootstrap_key(transport, 1, harden=True)
    assert 'completed' not in transport.calls


@pytest.mark.asyncio
async def test_apply_timeout_after_mutation_leaves_outcome_unknown():
    transport = Transport('timeout')
    with pytest.raises(ManualRecoveryRequired, match='apply outcome unknown'):
        await retire_bootstrap_key(transport, 1, harden=True)
    assert transport.content == b'after'
    assert transport.intent == 'intent'
    assert 'rollback' not in transport.calls
    assert 'completed' not in transport.calls


@pytest.mark.asyncio
async def test_apply_disconnect_without_status_preserves_intent():
    transport = Transport('disconnect')
    with pytest.raises(ManualRecoveryRequired, match='preserve intent and journal'):
        await retire_bootstrap_key(transport, 1, harden=True)
    assert transport.intent == 'intent'
    assert 'rollback' not in transport.calls
    assert 'completed' not in transport.calls


@pytest.mark.asyncio
async def test_apply_cancellation_propagates_without_rollback():
    transport = Transport('cancel')
    with pytest.raises(asyncio.CancelledError):
        await retire_bootstrap_key(transport, 1, harden=True)
    assert transport.intent == 'intent'
    assert 'rollback' not in transport.calls
    assert 'completed' not in transport.calls
