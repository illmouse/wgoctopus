import copy
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy.orm import sessionmaker

from bind_fixture import push_in_sync
from test_bind_ack_guard import setup_route
from test_verified_bind_ack import Transport, response
from wgoctopus_orch import service
from wgoctopus_orch.models import NodeRevision
from wgoctopus_orch.push import push_node
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.revision_history import current_state


def scheduler(session, crypto):
    return Reconciler(sessionmaker(bind=session.get_bind()), lambda node: None, SimpleNamespace(), crypto=crypto)


@pytest.mark.asyncio
async def test_ready_hop_published_once_and_restart_recovers(session, crypto):
    hop, backend, instance = setup_route(session, crypto)
    old = current_state(session, hop.id, crypto)
    service.set_placement_bind(session, instance.id, backend.id, '192.0.2.11', crypto)
    session.commit()
    reconciler = scheduler(session, crypto)
    reconciler._publish_ready_hops({backend.id})
    session.expire_all()
    assert current_state(session, hop.id, crypto) == old
    desired = current_state(session, backend.id, crypto)
    await push_in_sync(session, backend.id, transport=Transport([response(desired)]), crypto=crypto)
    session.commit()
    reconciler = scheduler(session, crypto)
    reconciler._publish_ready_hops({backend.id})
    session.expire_all()
    published = current_state(session, hop.id, crypto)
    assert published['revision'] == old['revision'] + 1
    assert published['hop']['routes'][0]['backend_ip'] == '192.0.2.11'
    assert hop.id in reconciler._kicks and hop.id in reconciler._forced
    reconciler._kicks.clear()
    reconciler._publish_ready_hops({backend.id})
    session.expire_all()
    assert current_state(session, hop.id, crypto) == published
    assert not reconciler._kicks

    service.set_placement_bind(session, instance.id, backend.id, None, crypto)
    session.commit()
    reconciler._publish_ready_hops({backend.id})
    session.expire_all()
    assert current_state(session, hop.id, crypto) == published
    desired = current_state(session, backend.id, crypto)
    await push_in_sync(session, backend.id, transport=Transport([response(desired)]), crypto=crypto)
    session.commit()
    reconciler._publish_ready_hops({backend.id})
    session.expire_all()
    assert current_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.10'


@pytest.mark.asyncio
@pytest.mark.parametrize('bad', ['failure', 'invalid'])
async def test_failed_or_invalid_get_never_publishes(session, crypto, bad):
    hop, backend, instance = setup_route(session, crypto)
    old = current_state(session, hop.id, crypto)
    service.set_placement_bind(session, instance.id, backend.id, '192.0.2.11', crypto)
    desired = current_state(session, backend.id, crypto)
    if bad == 'invalid':
        desired = copy.deepcopy(desired)
        desired['interfaces'][0]['bind_ip'] = '192.0.2.12'
        reply = response(desired)
    else:
        reply = httpx.ConnectError('offline', request=httpx.Request('GET', 'http://agent/v1/state'))
    await push_node(session, backend.id, transport=Transport([reply]), crypto=crypto)
    session.commit()
    reconciler = scheduler(session, crypto)
    reconciler._publish_ready_hops({backend.id})
    session.expire_all()
    assert current_state(session, hop.id, crypto) == old
    assert not reconciler._kicks
