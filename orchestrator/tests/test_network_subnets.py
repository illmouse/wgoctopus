import pytest
from sqlalchemy import select

from wgoctopus_orch import service
from wgoctopus_orch.models import Placement
from wgoctopus_orch.renderer import render_node_state


@pytest.mark.parametrize('role', ['active', 'standby'])
@pytest.mark.parametrize('address', ['10.0.0.2/24', '10.0.0.129/25', '10.0.1.1/16'])
def test_overlap_rejected_on_same_node(session, crypto, role, address):
    node = service.create_node(session, 'backend', '192.0.2.10', 'root', crypto=crypto)
    first = service.create_instance(session, 'wg0', 12000, '10.0.0.1/24', crypto=crypto)
    second = service.create_instance(session, 'wg1', 12001, address, crypto=crypto)
    service.place(session, first.id, node.id, crypto=crypto)
    with pytest.raises(ValueError, match='overlaps'):
        service.place(session, second.id, node.id, role=role, crypto=crypto)
    assert session.scalar(select(Placement.id).where(Placement.instance_id == second.id)) is None


def test_same_subnet_on_distinct_nodes_allowed(session, crypto):
    for index in range(2):
        node = service.create_node(session, f'node{index}', f'192.0.2.{10+index}', 'root', crypto=crypto)
        instance = service.create_instance(session, f'wg{index}', 12000+index, '10.0.0.1/24', crypto=crypto)
        service.place(session, instance.id, node.id, crypto=crypto)
        assert len(render_node_state(session, node.id, crypto)['interfaces']) == 1


def test_adjacent_subnets_allowed_and_publication_guards_bypass(session, crypto):
    node = service.create_node(session, 'backend', '192.0.2.10', 'root', crypto=crypto)
    first = service.create_instance(session, 'wg0', 12000, '10.0.0.1/25', crypto=crypto)
    second = service.create_instance(session, 'wg1', 12001, '10.0.0.129/25', crypto=crypto)
    service.place(session, first.id, node.id, crypto=crypto)
    service.place(session, second.id, node.id, role='standby', crypto=crypto)
    assert len(render_node_state(session, node.id, crypto)['interfaces']) == 2
    second.address = '10.0.0.2/24'
    session.flush()
    with pytest.raises(ValueError, match='overlaps'):
        render_node_state(session, node.id, crypto)
