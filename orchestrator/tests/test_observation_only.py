import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy.orm import sessionmaker

from fastapi.testclient import TestClient

from wgoctopus_orch.api import create_app
from wgoctopus_orch.config import Settings
from wgoctopus_orch.metrics import render_metrics
from wgoctopus_orch.models import Node, NodeObserved, NodeRevision
from wgoctopus_orch.reconciler import NodeState, Reconciler


@pytest.mark.parametrize('remote_revision,checksum,expected', [(1, 'old', NodeState.DRIFT), (2, 'changed', NodeState.OBSERVED), (2, None, NodeState.OBSERVED), (2, 'old', NodeState.OBSERVED)])
def test_pinned_observation_and_drift(session, crypto, monkeypatch, remote_revision, checksum, expected):
    node = Node(id=42, name='observed', ssh_host='host', ssh_user='root', mgmt_mode='push',
                agent_token_enc='token', pinned=True)
    session.add(node)
    session.add(NodeRevision(node_id=42, desired_revision=2))
    session.add(NodeObserved(node_id=42, applied_revision=2, applied_checksum='old'))
    session.commit()
    requests = []

    class Connection:
        def verified_identity_receipt(self):
            return SimpleNamespace(node_key=42, address=(node.ssh_host, node.ssh_port, node.ssh_user, node.agent_port, node.mgmt_mode))

        def diagnostic_connection_current(self):
            return True

        async def request(self, method, path, **kwargs):
            requests.append((method, path))
            if path == '/v1/state':
                return httpx.Response(200, json={'revision': remote_revision, 'checksum': checksum, 'state': {}}, request=httpx.Request(method, 'http://agent' + path))
            return httpx.Response(200, text='test_metric 1\n', request=httpx.Request(method, 'http://agent' + path))

    class Transport:
        @asynccontextmanager
        async def open(self, node):
            yield Connection()

    settings = Settings(reconcile_observation_only=True)
    reconciler = Reconciler(sessionmaker(bind=session.get_bind()), lambda node: Transport(), settings)
    asyncio.run(reconciler.reconcile_once())
    assert reconciler.status()[42].state == expected
    monkeypatch.setenv('WGOCTOPUS_API_TOKEN', 'test-admin-token')
    app = create_app(session_factory=sessionmaker(bind=session.get_bind()),
                     reconciler=reconciler, crypto=crypto, migrate=False)
    response = TestClient(app).get('/v1/status', headers={'Authorization': 'Bearer test-admin-token'})
    assert response.status_code == 200
    counts = response.json()['nodes_by_state']
    assert counts['OBSERVED'] == (expected == NodeState.OBSERVED)
    assert counts['UNKNOWN'] == (expected == NodeState.DRIFT)
    assert sum(counts.values()) == 1
    assert requests == [('GET', '/v1/state'), ('GET', '/metrics')]
    metrics = render_metrics(session, reconciler, settings=settings)
    assert f'state=\"{expected.value}\"' in metrics
    assert reconciler.scrapes()[42].ok
    session.expire_all()
    observed = session.get(NodeObserved, 42)
    assert observed.applied_revision == 2
    assert observed.applied_checksum == 'old'
    assert observed.bind_ack_revision is None


def test_unverified_connection_never_requests_state(session):
    session.add(Node(id=42, name='unverified', ssh_host='host', ssh_user='root', mgmt_mode='push', agent_token_enc='token', pinned=True))
    session.commit()

    class Connection:
        def verified_identity_receipt(self):
            return None

        async def request(self, *args, **kwargs):
            pytest.fail('unverified connection must not request state')

    class Transport:
        @asynccontextmanager
        async def open(self, node):
            yield Connection()

    reconciler = Reconciler(sessionmaker(bind=session.get_bind()), lambda node: Transport(), Settings(reconcile_observation_only=True))
    asyncio.run(reconciler.reconcile_once())
    assert reconciler.status()[42].state == NodeState.UNKNOWN


def test_startup_guards_and_real_routes(session, crypto, monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_RECONCILE_OBSERVATION_ONLY', 'true')
    monkeypatch.setenv('WGOCTOPUS_API_TOKEN', 'test-admin-token')
    monkeypatch.setenv('WGOCTOPUS_REVIEWED_EXECUTION', 'true')
    session.add(Node(id=42, name='node', ssh_host='host', ssh_user='root', mgmt_mode='push', agent_token_enc=crypto.encrypt('token'), pinned=True))
    session.commit()
    app = create_app(session_factory=sessionmaker(bind=session.get_bind()), crypto=crypto, migrate=False)
    headers = {'Authorization': 'Bearer test-admin-token'}
    with TestClient(app) as client:
        assert app.state.reconciler.observation_only
        assert app.state.failover is None
        assert app.state.health_checker is None
        assert client.post('/v1/nodes/42/provision', json={}, headers=headers).status_code == 409
        assert client.post('/v1/nodes/42/dangerous-preview', headers=headers).status_code == 409
        assert client.post('/v1/nodes/42/dangerous-approval', json={}, headers=headers).status_code == 409
        assert client.post('/v1/nodes/42/apply-dangerous', json={'confirm': True}, headers=headers).status_code == 409


@pytest.mark.parametrize('name,value', [('WGOCTOPUS_TRANSPORT', 'direct'), ('WGOCTOPUS_SSH_TOFU', 'true'), ('WGOCTOPUS_PULL_LISTEN', '127.0.0.1:0'), ('WGOCTOPUS_BOOTSTRAP_FILE', '/tmp/unused')])
def test_conflicting_startup_options_fail_closed(session, crypto, monkeypatch, name, value):
    monkeypatch.setenv('WGOCTOPUS_RECONCILE_OBSERVATION_ONLY', 'true')
    monkeypatch.setenv(name, value)
    app = create_app(session_factory=sessionmaker(bind=session.get_bind()), crypto=crypto, migrate=False)
    with pytest.raises(ValueError, match='observation-only'):
        with TestClient(app):
            pytest.fail('conflicting startup must fail')


def test_bootstrap_seeded_observation_conflict_stops_before_workers(session, crypto, monkeypatch, tmp_path):
    bootstrap_file = tmp_path / 'bootstrap.yaml'
    bootstrap_file.write_text('''version: 1
settings:
  values:
    reconcile_observation_only: true
''')
    monkeypatch.setenv('WGOCTOPUS_BOOTSTRAP_FILE', str(bootstrap_file))
    monkeypatch.delenv('WGOCTOPUS_RECONCILE_OBSERVATION_ONLY', raising=False)

    class Provision:
        def recover_interrupted(self):
            pytest.fail('provisioning must not start')

        async def shutdown(self):
            pass

    app = create_app(session_factory=sessionmaker(bind=session.get_bind()), crypto=crypto,
                     migrate=False, provision=Provision())
    with pytest.raises(ValueError, match='observation-only'):
        with TestClient(app):
            pytest.fail('bootstrap conflict must prevent startup')
    assert app.state.settings.reconcile_observation_only is True
    monkeypatch.setenv('WGOCTOPUS_BOOTSTRAP_APPLY', 'false')
    restarted = create_app(session_factory=sessionmaker(bind=session.get_bind()), crypto=crypto, migrate=False)
    with TestClient(restarted):
        assert restarted.state.observation_only
        assert restarted.state.reconciler.observation_only


def test_bootstrap_observation_env_precedence(session, crypto, monkeypatch, tmp_path):
    bootstrap_file = tmp_path / 'bootstrap.yaml'
    bootstrap_file.write_text('''version: 1
settings:
  values:
    reconcile_observation_only: true
''')
    monkeypatch.setenv('WGOCTOPUS_BOOTSTRAP_FILE', str(bootstrap_file))
    monkeypatch.setenv('WGOCTOPUS_RECONCILE_OBSERVATION_ONLY', 'false')
    app = create_app(session_factory=sessionmaker(bind=session.get_bind()), crypto=crypto, migrate=False)
    with TestClient(app):
        assert not app.state.observation_only
        assert not app.state.reconciler.observation_only


@pytest.mark.parametrize('startup_mode', [False, True])
def test_observation_mode_changes_only_after_restart(session, crypto, monkeypatch, startup_mode):
    monkeypatch.delenv('WGOCTOPUS_RECONCILE_OBSERVATION_ONLY', raising=False)
    monkeypatch.setenv('WGOCTOPUS_API_TOKEN', 'test-admin-token')
    factory = sessionmaker(bind=session.get_bind())
    app = create_app(session_factory=factory, crypto=crypto, migrate=False)
    if startup_mode:
        from wgoctopus_orch.settings_live import LiveSettings
        live = LiveSettings()
        live.attach_db(factory, crypto)
        live.write('reconcile_observation_only', True, 'test')
    with TestClient(app) as client:
        assert app.state.observation_only == startup_mode
        app.state.settings.write('reconcile_observation_only', not startup_mode, 'test')
        assert app.state.observation_only == startup_mode
        assert app.state.reconciler.observation_only == startup_mode
        if startup_mode:
            headers = {'Authorization': 'Bearer test-admin-token'}
            assert client.post('/v1/nodes/rotate-ssh-keys', headers=headers).status_code == 409
            assert client.post('/v1/nodes/42/rotate-ssh-key', headers=headers).status_code == 409
    restarted = create_app(session_factory=factory, crypto=crypto, migrate=False)
    with TestClient(restarted):
        assert restarted.state.observation_only != startup_mode
        assert restarted.state.reconciler.observation_only != startup_mode
