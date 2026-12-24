"""Resolve hop destinations without DNS or coupling them to egress SNAT."""

import ipaddress

from sqlalchemy import select

from .models import HopLink, Instance, Node


def usable_backend_ip(value):
    try:
        address = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        return None
    if (address.is_unspecified or address.is_loopback or address.is_multicast or
            address.is_link_local or int(address) == 0xFFFFFFFF):
        return None
    return str(address)


def backend_details(node):
    explicit = getattr(node, 'backend_ip', None)
    address = usable_backend_ip(explicit or getattr(node, 'ssh_host', None))
    return {'backend_ip_effective': address,
            'backend_ip_source': ('explicit' if explicit else 'ssh_host') if address else 'missing'}


def effective_backend_ip(node):
    return backend_details(node)['backend_ip_effective']


def hop_target(node, bind_ip=None):
    return usable_backend_ip(bind_ip) if bind_ip is not None else effective_backend_ip(node)


def backend_reason(node, hop, bind_ip=None):
    address = hop_target(node, bind_ip)
    if not address:
        return 'backend_ip_missing'
    if address == hop.hop_ip:
        return 'backend_ip_matches_hop'
    return None


def require_backend(node, hop, bind_ip=None):
    reason = backend_reason(node, hop, bind_ip)
    if reason:
        name = getattr(node, 'name', 'unknown')
        raise ValueError(f'{reason}: node {name}; set an explicit unicast IPv4 Backend IP reachable from hop {hop.name} (default: SSH IPv4)')


def require_instance_backend(session, instance_id, node, bind_ip=None):
    for hop in session.scalars(select(Node).join(HopLink, HopLink.hop_id == Node.id)
                               .where(HopLink.instance_id == instance_id)):
        require_backend(node, hop, bind_ip)


def validate_node_backends(session, node):
    from .renderer import active_placement

    for link in session.scalars(select(HopLink)).all():
        active = active_placement(session, link.instance_id)
        if active and (active.node_id == node.id or link.hop_id == node.id):
            require_backend(session.get(Node, active.node_id), session.get(Node, link.hop_id), active.bind_ip)


def hop_link_details(session, hop_id, instance_id):
    from .renderer import active_placement

    instance = session.get(Instance, instance_id)
    hop = session.get(Node, hop_id)
    active = active_placement(session, instance_id)
    backend = session.get(Node, active.node_id) if active else None
    details = backend_details(backend)
    if active and active.bind_ip is not None:
        details = {'backend_ip_effective': hop_target(backend, active.bind_ip), 'backend_ip_source': "bind_ip"}
    reason = backend_reason(backend, hop, active.bind_ip) if active else 'no_active_placement'
    return {'instance_id': instance_id, 'name': instance.name, 'listen_port': instance.listen_port,
            'active_node_id': active.node_id if active else None,
            'active_node_name': backend.name if backend else None,
            'backend_ip': details['backend_ip_effective'],
            'backend_ip_source': details['backend_ip_source'],
            'ready': reason is None, 'reason': reason}
