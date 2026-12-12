"""Validate client subnet compatibility for interfaces sharing a node."""

import ipaddress

from sqlalchemy import select

from .models import Instance, Placement


def check_node_subnets(session, node_id, candidate=None):
    instances = list(session.scalars(
        select(Instance).join(Placement, Placement.instance_id == Instance.id)
        .where(Placement.node_id == node_id).order_by(Instance.id)
    ))
    if candidate is not None and all(item.id != candidate.id for item in instances):
        instances.append(candidate)
    networks = []
    for instance in instances:
        network = ipaddress.ip_interface(instance.address).network
        for other, subnet in networks:
            if network.version == subnet.version and network.overlaps(subnet):
                raise ValueError(
                    f"client subnet {network} of instance {instance.name} overlaps "
                    f"{subnet} of instance {other.name} on node {node_id}"
                )
        networks.append((instance, network))
