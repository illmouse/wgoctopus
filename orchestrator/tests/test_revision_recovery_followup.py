from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from test_bind_ack_guard import setup_route
from test_verified_bind_ack import Transport, response, setup_node
from wgoctopus_orch import service
from wgoctopus_orch.alerts import AlertDispatcher
from wgoctopus_orch.api import create_app
from wgoctopus_orch.config import Settings
from wgoctopus_orch.models import AlertState, Event, NodeObserved, ProvisionJob
from wgoctopus_orch.provision import ProvisionError, ProvisionRunner
from wgoctopus_orch.push import push_node
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
@pytest.mark.parametrize('offline', [False, True])
async def test_restart_needs_fresh_backend_before_publishing_hop(session, crypto, offline):
    hop, backend, instance = setup_route(session, crypto)
    before = current_state(session, hop.id, crypto)
    service.set_placement_bind(session, instance.id, backend.id, '192.0.2.11', crypto)
    desired = current_state(session, backend.id, crypto)
    await push_node(session, backend.id, transport=Transport([response(desired)]), crypto=crypto)
    session.commit()
    writes = []

    class ReadOnlySpy(Transport):
        async def request(self, method, path, **kwargs):
            if method == 'PUT':
                writes.append(kwargs['json'])
            return await super().request(method, path, **kwargs)

    backend_reply = (httpx.ConnectError('offline') if offline else response(desired, runtime_verified=False))
    factory = sessionmaker(bind=session.get_bind())
    transports = {hop.id: ReadOnlySpy([response(before)]), backend.id: ReadOnlySpy([backend_reply])}
    restarted = Reconciler(factory, lambda node: transports[node.id], Settings(scrape_enabled=False), crypto=crypto)
    await restarted.reconcile_once()
    session.expire_all()
    if offline:
        assert current_state(session, hop.id, crypto) == before
        assert hop.id not in restarted._kicks
    else:
        published = current_state(session, hop.id, crypto)
        assert published['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
        assert hop.id in restarted._kicks
    assert not writes


@pytest.mark.asyncio
async def test_revision_alert_survives_rate_limit_and_restart(session):
    factory = sessionmaker(bind=session.get_bind())
    session.add(AlertState(key='last_event_id', value='0'))
    regular = Event(kind='reconcile.error', subject='7', data={'error_kind': 'TimeoutError'})
    ahead = Event(kind='reconcile.error', subject='42', data={
        'node_name': 'test-edge', 'error_kind': 'revision_ahead', 'node_revision': 7, 'desired_revision': 2,
    })
    session.add_all([regular, ahead])
    session.commit()
    sent = []

    async def send(text):
        sent.append(text)

    notifier = SimpleNamespace(send=send)
    await AlertDispatcher(factory, notifier, max_per_minute=1).poll_once()
    assert len(sent) == 1
    assert session.get(AlertState, 'last_event_id').value == str(regular.id)
    await AlertDispatcher(factory, notifier, max_per_minute=1).poll_once()
    assert len(sent) == 2
    assert 'test-edge' in sent[1] and 'node revision 7 is higher than desired revision 2' in sent[1]
    session.expire_all()
    assert session.get(AlertState, 'last_event_id').value == str(ahead.id)


@pytest.mark.asyncio
async def test_operator_release_requires_confirmation_and_fresh_non_ahead_revision(session, crypto, monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_API_TOKEN', 'issue38-test-token')
    node, desired = setup_node(session, crypto)
    ident = node.id
    ahead = dict(desired, revision=desired['revision'] + 1)
    observed = session.get(NodeObserved, ident)
    observed.quarantine_node_revision = ahead['revision']
    observed.state = 'blocked_revision_ahead'
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    pool = Transport([response(ahead), (200, {'revision': desired['revision']})])
    kicks = []
    reconciler = SimpleNamespace(transport_factory=lambda _: pool, kick=lambda *args, **kw: kicks.append((args, kw)))
    app = create_app(session_factory=factory, reconciler=reconciler, crypto=crypto)
    path = f'/v1/nodes/{ident}/revision-quarantine/release'
    headers = {'Authorization': 'Bearer issue38-test-token'}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
        assert (await client.post(path, json={'confirm': True})).status_code == 401
        assert (await client.post(path, headers=headers, json={'confirm': 1})).status_code == 422
        assert (await client.post(path, headers=headers, json={'confirm': True})).status_code == 409
        assert not kicks
        accepted = await client.post(path, headers=headers, json={'confirm': True})
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()['quarantined'] is False
        assert (await client.post(path, headers=headers, json={'confirm': True})).status_code == 409
    session.expire_all()
    assert session.get(NodeObserved, ident).quarantine_node_revision is None
    audit, = session.scalars(select(Event).where(Event.kind == 'node.revision_quarantine_released')).all()
    assert audit.subject == str(ident)
    assert audit.data['actor'] and audit.data['quarantined_node_revision'] == ahead['revision']
    assert audit.data['node_revision'] == audit.data['desired_revision'] == desired['revision']
    assert kicks == [((ident,), {'force': True})]


@pytest.mark.asyncio
async def test_auto_provision_checks_quarantine_at_admission_and_execution(session, crypto):
    node, _ = setup_node(session, crypto)
    ident = node.id
    node.provision_options = {'auto': True}
    session.commit()
    factory = sessionmaker(bind=session.get_bind())
    runner = ProvisionRunner(factory, crypto, Settings())
    job_id = runner.create_job(ident, automatic=True)
    manual_or_auto = service.create_node(session, 'auto-blocked', '192.0.2.20', 'root', crypto=crypto)
    manual_or_auto.provision_options = {'auto': True}
    for node_id in (ident, manual_or_auto.id):
        session.get(NodeObserved, node_id).quarantine_node_revision = 7
    session.commit()
    assert runner.auto_provision() == []
    assert session.scalar(select(ProvisionJob.id).where(ProvisionJob.node_id == manual_or_auto.id)) is None

    async def unexpected(_):
        pytest.fail('queued auto-provision touched quarantined node')

    with pytest.raises(ProvisionError, match='node revision quarantine'):
        await runner._run_auto_job(job_id, ident, unexpected)
    session.expire_all()
    assert session.get(ProvisionJob, job_id).state == 'failed'
    assert runner.create_job(manual_or_auto.id)
