import jsonschema
import pytest
from sqlalchemy import select

from wgoctopus_orch import service
from wgoctopus_orch.models import Placement
from wgoctopus_orch.renderer import render_node_state


@pytest.mark.parametrize('address', ['192.0.2.10', '10.0.0.10'])
def test_bind_render_and_legacy_omission(session, crypto, address):
    node = service.create_node(session, 'backend', '192.0.2.10', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    placement = session.scalar(select(Placement).where(Placement.instance_id == instance.id))
    legacy = render_node_state(session, node.id, crypto)
    assert 'bind_ip' not in legacy['interfaces'][0]
    placement.bind_ip = address
    session.flush()
    rendered = render_node_state(session, node.id, crypto)
    assert rendered['interfaces'][0].pop('bind_ip') == address
    assert rendered == legacy
    placement.bind_ip = None
    session.flush()
    assert render_node_state(session, node.id, crypto) == legacy


@pytest.mark.parametrize('address', ['', '0.0.0.0', '127.1.2.3', '224.0.0.1', '239.255.0.1', '255.255.255.255', '::1', '192.168.001.1', 'not-an-ip'])
def test_invalid_bind_rejected_by_renderer(session, crypto, address):
    node = service.create_node(session, 'backend', '192.0.2.10', 'root', crypto=crypto)
    instance = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    service.place(session, instance.id, node.id, crypto=crypto)
    placement = session.scalar(select(Placement).where(Placement.instance_id == instance.id))
    placement.bind_ip = address
    session.flush()
    with pytest.raises(jsonschema.ValidationError):
        render_node_state(session, node.id, crypto)
