import json

import pytest
from sqlalchemy.orm import sessionmaker

from test_bind_ack_guard import setup_route
from test_verified_bind_ack import Transport, response
from wgoctopus_orch.config import Settings
from wgoctopus_orch.models import NodeObserved, NodeRevisionHistory
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.renderer import HopBindUnconfirmed, render_node_state
from wgoctopus_orch.revision_history import current_state


@pytest.mark.asyncio
async def test_direct_renderer_rejects_snapshot_content_drift(session, crypto):
    hop, backend, _ = setup_route(session, crypto, bind_ip='192.0.2.11')
    desired = current_state(session, backend.id, crypto)
    session.commit()
    reconciler = Reconciler(sessionmaker(bind=session.get_bind()),
                            lambda _: Transport([response(desired)]),
                            Settings(scrape_enabled=False), crypto=crypto)
    await reconciler.reconcile_once([backend.id])
    session.expire_all()
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
    observed = session.get(NodeObserved, backend.id)
    history = session.get(NodeRevisionHistory, observed.bind_ack_history_id)
    snapshot = json.loads(crypto.decrypt(history.encrypted_state))
    snapshot['interfaces'][0]['private_key'] = 'tampered'
    history.encrypted_state = crypto.encrypt(json.dumps(snapshot))
    session.flush()
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)
