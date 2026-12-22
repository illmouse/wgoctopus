import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Event, Node, NodeObserved
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.ssh_identity import IDENTITY_MESSAGES, IdentityFailure, identity_failure
from wgoctopus_orch.ssh_pool import SshBackoffError


def test_identity_failure_classification():
    node = SimpleNamespace(ssh_host='192.0.2.1', ssh_port=22)
    identity = SimpleNamespace(trusted_key='approved', trusted_host='192.0.2.1', trusted_port=22,
                               observed_key=None, observed_host='192.0.2.1', observed_port=22)
    assert identity_failure(node, None).code == 'identity_approval_required'
    assert identity_failure(node, identity).code == 'identity_observation_required'
    identity.observed_key = 'different'
    assert identity_failure(node, identity).code == 'identity_mismatch'
    identity.observed_host = '192.0.2.2'
    assert identity_failure(node, identity).code == 'identity_changed'


def test_cause_survives_backoff_and_restart_and_override_refused(session):
    session.add(Node(id=1, name='node', ssh_host='192.0.2.1', ssh_user='root',
                     mgmt_mode='ssh', agent_token_enc='secret'))
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    settings = SimpleNamespace(reconcile_max_backoff=300, reconcile_blocked_recheck=60)
    def transport(node):
        raise SshBackoffError(node.id, 5, 'identity_mismatch')
    reconciler = Reconciler(factory, transport, settings)
    outcome = asyncio.run(reconciler._one(1))
    assert outcome.code == 'identity_mismatch'
    assert outcome.error == IDENTITY_MESSAGES[outcome.code]
    session.expire_all()
    assert session.get(NodeObserved, 1).last_error == outcome.code
    restarted = Reconciler(factory, transport, settings)
    assert restarted.status()[1].last_outcome.code == outcome.code
    restarted._one = AsyncMock()
    refusal = asyncio.run(restarted.apply_dangerous(1))
    assert refusal.code == 'preview_unavailable'
    restarted._one.assert_not_awaited()
    events = session.scalars(select(Event).where(Event.subject == '1')).all()
    assert any(event.kind == 'reconcile.dangerous_override_refused' for event in events)
    assert not any(event.kind == 'reconcile.dangerous_override' for event in events)
    assert 'secret' not in str(outcome)
    assert 'secret' not in str(IdentityFailure('identity_mismatch'))
