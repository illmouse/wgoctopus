from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.api import create_app
from wgoctopus_orch.models import Node, NodeObserved
from wgoctopus_orch.reconciler import NodeState


def test_status_counts_preserve_existing_states_and_fallback(session, crypto, monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_API_TOKEN', 'test-admin-token')
    states = [state.value for state in NodeState]
    states.extend(['FUTURE_STATE', None, 'OBSERVED'])
    for node_id, state in enumerate(states, 1):
        session.add(Node(id=node_id, name=f'node-{node_id}', ssh_host='host',
                         ssh_user='root', mgmt_mode='push', agent_token_enc='token'))
        if state is not None:
            session.add(NodeObserved(node_id=node_id, state=state))
    session.commit()
    live = SimpleNamespace(status=lambda: {len(states): SimpleNamespace(state=NodeState.IN_SYNC)})
    app = create_app(session_factory=sessionmaker(bind=session.get_bind()),
                     reconciler=live, crypto=crypto, migrate=False)
    response = TestClient(app).get('/v1/status', headers={'Authorization': 'Bearer test-admin-token'})
    assert response.status_code == 200
    counts = response.json()['nodes_by_state']
    for state in NodeState:
        if state not in {NodeState.UNKNOWN, NodeState.DRIFT, NodeState.IN_SYNC}:
            assert counts[state.value] == 1
    assert counts['IN_SYNC'] == 2
    assert counts['UNKNOWN'] == 4  # UNKNOWN, DRIFT, unrecognized, and missing
    assert sum(counts.values()) == len(states)
