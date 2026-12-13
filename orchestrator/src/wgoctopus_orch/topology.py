"""Read-only infrastructure topology, with no client inventory or secret fields.

Pass only a role obtained from server-side authentication. Labels are plain text:
use Jinja autoescape / DOM textContent, never innerHTML. Only configured endpoint, explicit ingress
and effective SNAT addresses are allowed, plus the selected SSH endpoint fallback.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import ip_address

from sqlalchemy import select
from sqlalchemy.orm import Session

from .backend import backend_reason, effective_backend_ip
from .models import HopLink, Instance, Node, NodeObserved, NodeRevision, Placement, Probe
from .service import validate_endpoint_host
from .webauth import has_role


@dataclass(frozen=True)
class TopologyProbeObservation:
    """Evaluation time, not retrieval time; current ProbeStatus cannot supply it."""

    state: str
    observed_at: datetime


def _utc(value):
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _fresh(value, now, max_age):
    return value is not None and 0 <= (now - _utc(value)).total_seconds() <= max_age


def _endpoint_host(instance):
    try:
        value = validate_endpoint_host(instance.endpoint_host)
    except ValueError:
        return None
    if not value:
        return None
    if value.count(":") == 1 and value.rsplit(":", 1)[1].isdigit():
        host, port = value.rsplit(":", 1)
        return host if int(port) == instance.listen_port else None
    return value


def _configured_ip(value):
    try:
        ip_address(value)
    except (ValueError, TypeError):
        return None
    return value


def _configured_endpoint(instance):
    try:
        validate_endpoint_host(instance.endpoint_host)
    except ValueError:
        return None
    return instance.endpoint_host


def _ssh_endpoint(node):
    value = node.ssh_host
    try:
        validated = validate_endpoint_host(value)
    except ValueError:
        return None
    if not validated or (value.count(':') == 1 and value.rsplit(':', 1)[1].isdigit()):
        return None
    return value


def _endpoint_display(address, port):
    if not address:
        return None
    try:
        ip = ip_address(address)
    except ValueError:
        if address.count(':') == 1 and address.rsplit(':', 1)[1].isdigit():
            return address
        return f'{address}:{port}'
    return f'[{address}]:{port}' if ip.version == 6 else f'{address}:{port}'


def _egress(instance, backend):
    if backend is None or backend.kind != 'awg':
        return {"method": "unknown", "source_ip": None, "configuration_source": None,
                "address_state": "unknown", "basis": "configuration",
                "public_ip_state": "unknown"}
    # Match renderer precedence. Without snat_ip the agent uses MASQUERADE.
    # Its dynamic source and any upstream public NAT address remain unknown.
    value = backend.snat_ip or instance.snat_ip
    address = _configured_ip(value)
    return {"method": "snat" if value else "masquerade", "source_ip": address,
            "configuration_source": ("node" if backend.snat_ip else "instance") if value else "default",
            "address_state": "configured" if address else "unknown",
            "basis": "configuration", "public_ip_state": "unknown"}


def build_topology_snapshot(
    session: Session,
    *,
    actor_role: str,
    now: datetime | None = None,
    probe_observations: Mapping[int, TopologyProbeObservation] | None = None,
    max_observation_age_seconds: float = 180,
) -> dict:
    """Return JSON-safe version 2 topology for all infrastructure-visible instances.

    Raises PermissionError before querying for ordinary users and unknown roles.
    HopLinks are independent ingress routes, never an ordered chain. Edges carry
    instance identity; physical nodes have no global active/standby role. Runtime
    health is unknown unless a timestamped probe evaluation is fresh. This helper
    performs no network access, decryption, mutation, or peer inventory queries.

    Address contract: endpoint_address is the validated stored value, unchanged,
    or the selected SSH host when the stored endpoint is blank. Linked hops are
    considered in HopLink id order; direct fallback uses selected active placement.
    An invalid nonempty stored endpoint remains unknown and never falls back;
    ingress_routes[].ingress_address is hop_ip; backend_address is explicit
    backend_ip only (the renderer may privately fall back to SSH IPv4). Direct
    ingress uses explicit backend_ip, or an endpoint IP already matched to the
    active backend. No DNS association is inferred: endpoint_candidate edges
    identify possible configured paths with association unknown.

    Egress is selected-active AWG configuration, with node snat_ip overriding
    instance snat_ip. Missing snat_ip means MASQUERADE with unknown source_ip.
    source_ip is a configured NAT source, never an observed public address.
    Internet nodes are conceptual; forwarding flags describe desired rules,
    not observed traffic, agent application, availability or reachability.
    """
    if not has_role(actor_role, "viewer"):
        raise PermissionError("infrastructure topology requires viewer role")
    if max_observation_age_seconds < 0:
        raise ValueError("max_observation_age_seconds must be nonnegative")
    now = _utc(now or datetime.now(UTC))
    instances = session.scalars(select(Instance).order_by(Instance.id)).all()
    nodes = {n.id: n for n in session.scalars(select(Node).order_by(Node.id))}
    placements = session.scalars(select(Placement).order_by(
        Placement.weight.desc(), Placement.node_id)).all()
    links = session.scalars(select(HopLink).order_by(HopLink.id)).all()
    observed = {o.node_id: o for o in session.scalars(select(NodeObserved))}
    revisions = {r.node_id: r for r in session.scalars(select(NodeRevision))}
    probes = {(p.hop_id, p.instance_id): p for p in session.scalars(select(Probe))}
    observations = probe_observations or {}
    elements, rows = [], []
    assigned_nodes = {p.node_id for p in placements} | {link.hop_id for link in links}

    def add_edge(identity, source, target, instance_id, kind, **fields):
        elements.append({"data": {"id": identity, "source": source, "target": target,
                                   "instance_id": instance_id, "kind": kind, **fields}})

    for instance in instances:
        iid = instance.id
        members = [p for p in placements if p.instance_id == iid and p.node_id in nodes]
        active = next((p for p in members if p.role == "active"), None)
        backend = nodes[active.node_id] if active else None
        ingress = [link for link in links if link.instance_id == iid
                   and link.hop_id in nodes and nodes[link.hop_id].kind == "hop"]
        endpoint_address = _configured_endpoint(instance)
        endpoint_source = 'configured' if endpoint_address else 'unknown'
        fallback_target = None
        if not instance.endpoint_host:
            candidates = [nodes[link.hop_id] for link in ingress] if ingress else (
                [backend] if backend and backend.kind == 'awg' else [])
            for candidate in candidates:
                address = _ssh_endpoint(candidate)
                if address:
                    endpoint_address = address
                    endpoint_source = 'hop_ssh' if ingress else 'placement_ssh'
                    fallback_target = candidate.id
                    break
        endpoint_display = _endpoint_display(endpoint_address, instance.listen_port)
        clients_id, endpoint_id = f"clients:{iid}", f"endpoint:{iid}"
        elements.extend([
            {"data": {"id": clients_id, "kind": "clients", "instance_id": iid,
                      "label": "Clients", "conceptual": True}},
            {"data": {"id": endpoint_id, "kind": "endpoint", "instance_id": iid,
                      "label": "Endpoint", "configured": bool(instance.endpoint_host),
                      'endpoint_address': endpoint_address, 'endpoint_source': endpoint_source,
                      'endpoint_display': endpoint_display, 'listen_port': instance.listen_port}},
        ])
        add_edge(f"clients-endpoint:{iid}", clients_id, endpoint_id, iid, "conceptual")
        host = _endpoint_host(instance)
        endpoint_targets = [fallback_target] if fallback_target is not None else []
        routes = []
        for link in ingress:
            hop = nodes[link.hop_id]
            reason = "no_active_placement" if backend is None else backend_reason(backend, hop)
            if reason is None and backend.kind != "awg":
                reason = "invalid_backend_kind"
            if reason is None and not (hop.hop_ip and hop.wan_interface):
                reason = "hop_not_configured"
            evidence = {"state": "unknown", "observed_at": None, "freshness": "absent"}
            probe = probes.get((hop.id, iid))
            observation = observations.get(probe.id) if probe else None
            if observation is not None:
                fresh = _fresh(observation.observed_at, now, max_observation_age_seconds)
                state = str(observation.state).lower()
                evidence = {"state": state if fresh and state in {"up", "down"} else "unknown",
                            "observed_at": _utc(observation.observed_at).isoformat(),
                            "freshness": "fresh" if fresh else "stale"}
            routes.append({'ingress_address': _configured_ip(hop.hop_ip),
                           'backend_address': _configured_ip(backend.backend_ip) if backend else None,
                           'forwarding_method': 'dnat_masquerade',
                           'basis': 'configuration', "hop_node_id": hop.id,
                           "backend_node_id": backend.id if backend else None,
                           "configuration": {"ready": reason is None, "reason": reason},
                           "probe": evidence})
            if backend:
                add_edge(f"ingress:{link.id}", f"node:{hop.id}", f"node:{backend.id}",
                         iid, "ingress", configuration_ready=reason is None,
                         basis='configuration', forwarding=reason is None)
            if endpoint_source == 'configured' and host and host == hop.hop_ip:
                endpoint_targets.append(hop.id)
        # A no-hop deployment alone does not establish where its endpoint resolves.
        if (not ingress and backend and backend.kind == "awg" and host
                and host == effective_backend_ip(backend)):
            endpoint_targets.append(backend.id)
        candidate_targets = [link.hop_id for link in ingress]
        if not ingress and backend and backend.kind == 'awg':
            candidate_targets = [backend.id]
        for target in candidate_targets:
            if target not in endpoint_targets:
                add_edge(f'endpoint-candidate:{iid}:{target}', endpoint_id, f'node:{target}',
                         iid, 'endpoint_candidate', association='unknown', forwarding=False,
                         basis='configuration')
        for target in endpoint_targets:
            add_edge(f"endpoint-target:{iid}:{target}", endpoint_id, f"node:{target}",
                     iid, 'endpoint_target',
                     association=('selected_ssh_fallback' if target == fallback_target
                                  else 'configured_address_match'),
                     basis='configuration')
        memberships = []
        for placement in members:
            role = placement.role if placement.role in {"active", "standby"} else "unknown"
            memberships.append({"node_id": placement.node_id, "role": role,
                                "selected_active": placement is active})
            add_edge(f"placement:{placement.id}", endpoint_id, f"node:{placement.node_id}",
                     iid, "placement", role=role, selected_active=placement is active,
                     forwarding=False)
        egress = _egress(instance, backend)
        snat_id, internet_id = None, None
        if backend and backend.kind == 'awg':
            snat_id, internet_id = f'snat:{iid}', f'internet:{iid}'
            elements.extend([
                {'data': {'id': snat_id, 'kind': 'snat', 'instance_id': iid,
                          'label': 'SNAT' if egress['method'] == 'snat' else 'MASQUERADE',
                          **egress}},
                {'data': {'id': internet_id, 'kind': 'internet', 'instance_id': iid,
                          'label': 'Internet', 'conceptual': True}},
            ])
            add_edge(f'egress:{iid}', f'node:{backend.id}', snat_id, iid, 'egress',
                     basis='configuration', forwarding=True)
            add_edge(f'snat-internet:{iid}', snat_id, internet_id, iid, 'internet',
                     conceptual=True, basis='configuration')
        direct_address = None
        if not ingress and backend and backend.kind == 'awg':
            direct_address = _configured_ip(backend.backend_ip)
            if direct_address is None and backend.id in endpoint_targets:
                direct_address = host
        rows.append({'id': iid, 'label': instance.name,
                     'endpoint_address': endpoint_address, 'endpoint_source': endpoint_source,
                     'endpoint_display': endpoint_display, 'listen_port': instance.listen_port,
                     'direct_ingress_address': direct_address,
                     'candidate_node_ids': candidate_targets,
                     'snat_id': snat_id, 'internet_id': internet_id, 'egress': egress,
                     "clients_id": clients_id, "endpoint_id": endpoint_id,
                     "endpoint_resolution": "matched" if endpoint_targets else "unknown",
                     "active_node_id": backend.id if backend else None,
                     "placements": memberships, "ingress_routes": routes})
    for node_id in sorted(nodes):
        node, obs, revision = nodes[node_id], observed.get(node_id), revisions.get(node_id)
        seen_at = obs.last_seen_at if obs else None
        fresh = _fresh(seen_at, now, max_observation_age_seconds)
        # Configuration convergence is independent of synthetic reachability evidence.
        convergence = "unknown"
        if (fresh and revision and revision.desired_checksum
                and obs.applied_revision is not None and obs.applied_checksum):
            convergence = "in_sync" if (obs.applied_revision == revision.desired_revision
                                         and obs.applied_checksum == revision.desired_checksum
                                         and obs.healthy) else "pending"
        elements.append({"data": {"id": f"node:{node_id}", "kind": "physical",
                                   "node_id": node_id, "label": node.name,
                                   "globally_unassigned": node_id not in assigned_nodes,
                                   "node_kind": node.kind, "enabled": node.enabled,
                                   "configuration": {"state": convergence,
                                       "observed_at": _utc(seen_at).isoformat() if seen_at else None,
                                       "freshness": ("fresh" if fresh else "stale")
                                       if seen_at else "absent"}}})
    return {"schema_version": 2, "generated_at": now.isoformat(),
            "instances": rows, "elements": elements}
