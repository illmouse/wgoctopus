"""Transactional operations for desired state."""

import hashlib
import ipaddress
import json
import os
import re
import secrets
from contextlib import contextmanager

import asyncssh
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .awgcps import generate_cps, validate_cps_chain
from .awgparams import generate_obfuscation, validate_obfuscation
from .backend import require_backend, require_instance_backend
from .crypto import Crypto
from .keys import derive_public, generate_keypair, generate_psk, next_free_peer_ip
from .models import (
    Event,
    HopLink,
    Instance,
    Node,
    NodeAddress,
    NodeObserved,
    NodeRevision,
    Peer,
    Placement,
    Probe,
    User,
    now_utc,
)
from .renderer import render_node_state
from .revision_history import record_revision

PROBE_OWNER = "__probe__"


def _crypto(crypto):
    return crypto or Crypto()


@contextmanager
def _transaction(session):
    with (session.begin_nested() if session.in_transaction() else session.begin()):
        yield


def _event(session, kind, subject, data=None):
    session.add(Event(kind=kind, subject=subject, data=data or {}))


def _default_obfuscation(mtu=None, version="2.0"):
    return generate_obfuscation(version=version, mtu=mtu or 1500)


def complete_import_obfuscation(obfuscation, mtu, version):
    required = {"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"}
    if not obfuscation:
        return obfuscation
    values = {**_default_obfuscation(mtu, version), **obfuscation} if not required <= obfuscation.keys() else dict(obfuscation)
    try:
        for key in ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4"):
            if key in values:
                values[key] = int(values[key])
    except (TypeError, ValueError):
        raise ValueError("invalid obfuscation parameters") from None
    return values


def validate_endpoint_host(value):
    if value is None:
        return None
    try:
        if len(value) > 253 or not value or any(c.isspace() for c in value) or "://" in value:
            raise ValueError
        if value.count(":") == 1:
            host, port = value.rsplit(":", 1)
            if port.isdigit():
                if not 1 <= int(port) <= 65535:
                    raise ValueError
                return f"{validate_endpoint_host(host)}:{port}"
        try:
            ipaddress.ip_address(value)
        except ValueError:
            value = value.removesuffix(".")
            if not value or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
                                for part in value.split(".")):
                raise ValueError
        return value
    except (TypeError, ValueError):
        raise ValueError("invalid endpoint_host") from None


def check_endpoint_host(session, instance_id, value):
    """Validate syntax and guard literal IPs against bypassing linked hops.

    DNS names may point at a hop or its public NAT address; their resolution is
    the client's responsibility and must not depend on the orchestrator's DNS.
    """
    value = validate_endpoint_host(value)
    hops = [ip for ip in session.scalars(select(Node.hop_ip).join(HopLink, HopLink.hop_id == Node.id)
                                         .where(HopLink.instance_id == instance_id)) if ip]
    if value and hops:
        host = value.rsplit(":", 1)[0] if value.count(":") == 1 and value.rsplit(":", 1)[1].isdigit() else value
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return value
        if address not in {ipaddress.ip_address(ip) for ip in hops}:
            raise ValueError("endpoint_host literal IP must be the hop IP of a linked hop: " + ", ".join(hops))
    return value


def _ip_list(value, parser, field):
    if value is None:
        return None
    try:
        entries = [parser(part.strip()) for part in value.split(",")]
        if not entries or any(not part.strip() for part in value.split(",")):
            raise ValueError
        return ", ".join(str(entry) for entry in entries)
    except (AttributeError, TypeError, ValueError):
        raise ValueError(f"invalid {field}") from None


def validate_client_dns(value):
    return _ip_list(value, ipaddress.ip_address, "client_dns")


def validate_client_allowed_ips(value):
    return _ip_list(value, ipaddress.ip_network, "client_allowed_ips")


def create_instance(session: Session, name, listen_port, address, *, obfuscation=None, mtu=None,
                    cps_profile=None, intensity="medium",
                    egress_interface=None, snat_ip=None, private_key=None, endpoint_host=None,
                    client_dns=None, client_keepalive=None, client_allowed_ips=None, crypto=None, awg_version="3.1"):
    if not re.fullmatch(r"[A-Za-z0-9_=+.-]{1,15}", name):
        raise ValueError("instance name must be a valid state interface name (1-15 characters)")
    ipaddress.ip_interface(address)
    if mtu is None and awg_version in ("3.0", "3.1"):
        mtu = 1280
    generated = obfuscation is None
    if generated:
        effective_mtu = mtu or 1500
        obfuscation = _default_obfuscation(effective_mtu, awg_version)
        if cps_profile is not None and cps_profile != "none":
            obfuscation.update({key: value for key, value in generate_cps(
                cps_profile, mtu=effective_mtu, intensity=intensity
            ).items() if value})
    try:
        checks = validate_obfuscation(obfuscation, mtu=mtu or 1500, version=awg_version)
        invalid = checks or validate_cps_chain(
            {key: value for key, value in obfuscation.items() if key in {f"i{i}" for i in range(1, 6)}}
        )
    except (AttributeError, TypeError, ValueError):
        invalid = True
    if invalid:
        raise ValueError("invalid obfuscation parameters")
    endpoint_host = validate_endpoint_host(endpoint_host)
    client_dns = validate_client_dns(client_dns)
    client_allowed_ips = validate_client_allowed_ips(client_allowed_ips)
    if client_keepalive is not None and (not isinstance(client_keepalive, int) or not 0 <= client_keepalive <= 65535):
        raise ValueError("invalid client_keepalive")
    try:
        if private_key is not None and (len(private_key) != 44 or len(__import__("base64").b64decode(private_key, validate=True)) != 32):
            raise ValueError
        public = derive_public(private_key) if private_key is not None else None
    except (ValueError, TypeError):
        raise ValueError("invalid private key") from None
    private, public_generated = generate_keypair() if private_key is None else (private_key, public)
    public = public or public_generated
    instance = Instance(name=name, listen_port=listen_port, address=address,
                        private_key_enc=_crypto(crypto).encrypt(private), public_key=public,
                        obfuscation=obfuscation, awg_version=awg_version, mtu=mtu,
                        egress_interface=egress_interface, snat_ip=snat_ip, endpoint_host=endpoint_host,
                        client_dns=client_dns, client_keepalive=client_keepalive,
                        client_allowed_ips=client_allowed_ips)
    with _transaction(session):
        session.add(instance)
        session.flush()
        _event(session, "instance.created", str(instance.id), {"name": name})
    return instance


class AddressConflict(ValueError):
    """Raised when an address cannot be changed because it is duplicated or in use (HTTP 409)."""


ADDRESS_MODES = {"static", "dynamic", "unknown"}


def _addr(value, field="address"):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        raise ValueError(f"invalid {field}") from None
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        raise ValueError(f"{field} must be a routable unicast address")
    return ip


def parse_address_line(line):
    """'ip' or 'ip/prefix' -> dict for add_node_address (UI textarea / bootstrap shorthand)."""
    address, _, prefix = str(line).strip().partition("/")
    return {"address": address, "prefix_len": int(prefix) if prefix else None}


def _address_row(session, node_id, item):
    if isinstance(item, str):
        item = parse_address_line(item)
    ip = _addr(item.get("address"))
    prefix = item.get("prefix_len")
    if prefix is not None and (isinstance(prefix, bool) or not isinstance(prefix, int) or not 0 <= prefix <= ip.max_prefixlen):
        raise ValueError("invalid prefix_len")
    mode = item.get("mode") or "static"
    if mode not in ADDRESS_MODES:
        raise ValueError("invalid mode")
    gateway = item.get("gateway")
    if gateway:
        gateway = str(_addr(gateway, "gateway"))
    interface = (item.get("interface") or "").strip() or None
    if interface is not None and not re.fullmatch(r"[A-Za-z0-9_=+.:@-]{1,15}", interface):
        raise ValueError("invalid interface")
    return NodeAddress(node_id=node_id, address=str(ip), prefix_len=prefix, interface=interface, mode=mode,
                       gateway=gateway or None, note=item.get("note") or None,
                       source="discovered" if item.get("source") == "discovered" else "manual")


def add_node_address(session: Session, node_id, item, *, actor="system"):
    with _transaction(session):
        if session.get(Node, node_id) is None:
            raise ValueError(f"unknown node {node_id}")
        row = _address_row(session, node_id, item)
        if session.scalar(select(NodeAddress.id).where(NodeAddress.node_id == node_id, NodeAddress.address == row.address)):
            raise AddressConflict("address already registered on this node")
        session.add(row)
        session.flush()
        _event(session, "node.address_added", str(node_id), {"address": row.address, "actor": actor})
    return row


def update_node_address(session: Session, node_id, address_id, changes, *, actor="system"):
    with _transaction(session):
        row = session.get(NodeAddress, address_id)
        if row is None or row.node_id != node_id:
            raise ValueError(f"unknown address {address_id}")
        merged = {"address": row.address, "prefix_len": row.prefix_len, "interface": row.interface, "mode": row.mode,
                  "gateway": row.gateway, "note": row.note, **changes}
        new = _address_row(session, node_id, merged)
        if new.address != row.address:
            raise ValueError("address cannot be changed")
        for key in ("prefix_len", "interface", "mode", "gateway", "note"):
            setattr(row, key, getattr(new, key))
        _event(session, "node.address_updated", str(node_id), {"address": row.address, "actor": actor})
    return row


def _snat_users(session, node_id, address):
    node = session.get(Node, node_id)
    names = [f"node {node.name}"] if _same_ip(node.snat_ip, address) else []
    for inst in session.scalars(select(Instance).join(Placement, Placement.instance_id == Instance.id)
                                .where(Placement.node_id == node_id)):
        if _same_ip(inst.snat_ip, address):
            names.append(f"instance {inst.name}")
    return names


def _same_ip(a, b):
    try:
        return bool(a) and ipaddress.ip_address(a) == ipaddress.ip_address(b)
    except ValueError:
        return a == b


def delete_node_address(session: Session, node_id, address_id, *, actor="system"):
    with _transaction(session):
        row = session.get(NodeAddress, address_id)
        if row is None or row.node_id != node_id:
            raise ValueError(f"unknown address {address_id}")
        used = _snat_users(session, node_id, row.address)
        if used:
            raise AddressConflict("address is used as snat_ip by " + ", ".join(used))
        session.delete(row)
        _event(session, "node.address_deleted", str(node_id), {"address": row.address, "actor": actor})


def check_node_snat(session: Session, node_id, snat_ip, pending=()):
    """snat_ip must be a registered address of the node when it has any (none registered: free-form, as before)."""
    if not snat_ip:
        return
    registered = [*session.scalars(select(NodeAddress.address).where(NodeAddress.node_id == node_id)), *pending] if node_id else list(pending)
    if registered and not any(_same_ip(snat_ip, a) for a in registered):
        raise ValueError("snat_ip must be one of the node's registered addresses")


def check_instance_snat(session: Session, instance_id, snat_ip):
    """Validate against every node the instance is placed on that has no own snat_ip override."""
    for node in session.scalars(select(Node).join(Placement, Placement.node_id == Node.id)
                                .where(Placement.instance_id == instance_id)):
        if not node.snat_ip:
            check_node_snat(session, node.id, snat_ip)


def create_node(session: Session, name, ssh_host, ssh_user, *, ssh_port=22, mgmt_mode="push",
                agent_port=18080, agent_token=None, egress_interface=None, snat_ip=None,
                enabled=True, kind="awg", wan_interface=None, hop_ip=None, backend_ip=None, pull_public_key=None,
                ssh_private_key=None, ssh_public_key=None, ssh_password=None, protected=False,
                provision_options=None, crypto=None, addresses=None, ssh_key_id=None):
    if mgmt_mode not in {"push", "pull", "auto"}:
        raise ValueError("mgmt_mode must be 'push', 'pull', or 'auto'")
    if ssh_private_key and not ssh_public_key:
        try:
            ssh_public_key = asyncssh.import_private_key(ssh_private_key).export_public_key().decode().strip()
        except (ValueError, asyncssh.Error):
            raise ValueError("invalid SSH private key") from None
    if ssh_public_key:
        try:
            ssh_public_key = " ".join(asyncssh.import_public_key(ssh_public_key)
                                      .export_public_key().decode().split()[:2])
        except (ValueError, asyncssh.Error):
            raise ValueError("invalid SSH public key") from None
    pending = [_address_row(session, None, item) for item in addresses or []]
    if len({a.address for a in pending}) != len(pending):
        raise ValueError("duplicate address")
    if pending and snat_ip:
        check_node_snat(session, None, snat_ip, [a.address for a in pending])
    if kind == "hop" and not hop_ip:
        try:  # an IPv4 SSH host is the natural public address of a hop
            hop_ip = str(ipaddress.IPv4Address(ssh_host))
        except ValueError:
            pass
    node = Node(name=name, ssh_host=ssh_host, ssh_port=ssh_port, ssh_user=ssh_user,
                mgmt_mode=mgmt_mode, agent_port=agent_port,
                agent_token_enc=_crypto(crypto).encrypt(agent_token or secrets.token_urlsafe(32)),
                egress_interface=egress_interface, snat_ip=snat_ip, enabled=enabled,
                kind=kind, wan_interface=wan_interface, hop_ip=hop_ip, backend_ip=backend_ip,
                pull_public_key=pull_public_key,
                ssh_private_key_enc=_crypto(crypto).encrypt(ssh_private_key) if ssh_private_key else None,
                ssh_public_key=ssh_public_key,
                ssh_password_enc=_crypto(crypto).encrypt(ssh_password) if ssh_password else None,
                protected=protected, provision_options=provision_options, ssh_key_id=ssh_key_id)
    with _transaction(session):
        session.add(node)
        session.flush()
        session.add_all([NodeRevision(node_id=node.id), NodeObserved(node_id=node.id)])
        for a in pending:
            a.node_id = node.id
        session.add_all(pending)
        _event(session, "node.created", str(node.id), {"name": name})
    return node


def _checksum(session, node_id, crypto):
    state = render_node_state(session, node_id, crypto)
    state.pop("revision")
    return hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def bump_revision(session: Session, node_id: int, crypto=None, *, actor="system", reason="publish") -> bool:
    crypto = _crypto(crypto)
    with _transaction(session):
        row = session.get(NodeRevision, node_id)
        if row is None:
            raise ValueError(f"unknown node {node_id}")
        checksum = _checksum(session, node_id, crypto)
        if row.desired_checksum == checksum:
            return False
        node = session.get(Node, node_id)
        if node.pinned:
            _event(session, "node.revision_blocked_pinned", str(node_id),
                   {"revision": row.desired_revision, "reason": reason})
            return False
        row.desired_revision += 1
        row.desired_checksum = checksum
        row.updated_at = now_utc()
        record_revision(
            session, node_id, row.desired_revision, checksum,
            render_node_state(session, node_id, crypto), crypto,
            actor=actor, reason=reason,
            keep=revision_keep(),
        )
        _event(session, "node.revision", str(node_id), {"revision": row.desired_revision, "checksum": checksum})
        return True


_revision_keep_source = None


def set_revision_keep_source(source):
    """Install (or clear, with None) the live accessor for the revision history length."""
    global _revision_keep_source
    _revision_keep_source = source


def revision_keep() -> int:
    if _revision_keep_source is not None:
        return int(_revision_keep_source())
    return int(os.getenv("WGOCTOPUS_REVISION_HISTORY_KEEP", "50"))


def _bump_hops(session, instance_id, crypto=None, *, actor="system", reason="publish"):
    for hop_id in session.scalars(select(HopLink.hop_id).where(HopLink.instance_id == instance_id)):
        bump_revision(session, hop_id, crypto, actor=actor, reason=reason)
    _bump_probe_runners(session, instance_id=instance_id, crypto=crypto)


def _bump_probe_runners(session, *, instance_id=None, hop_id=None, runner_node_id=None, crypto=None):
    query = select(Probe.runner_node_id)
    if instance_id is not None:
        query = query.where(Probe.instance_id == instance_id)
    if hop_id is not None:
        query = query.where(Probe.hop_id == hop_id)
    if runner_node_id is not None:
        query = query.where(Probe.runner_node_id == runner_node_id)
    for node_id in set(session.scalars(query)):
        bump_revision(session, node_id, crypto)


def place(session: Session, instance_id, node_id, role="active", weight=1, crypto=None):
    if role not in {"active", "standby"}:
        raise ValueError("role must be 'active' or 'standby'")
    with _transaction(session):
        node = session.get(Node, node_id)
        if node is not None and node.kind == "hop":
            raise ValueError("cannot place an instance on a hop node")
        if session.scalar(select(Probe.id).where(Probe.instance_id == instance_id, Probe.runner_node_id == node_id)):
            raise ValueError("node runs a probe of this instance; it cannot also host the instance")
        if role == 'active':
            require_instance_backend(session, instance_id, node)
        from .networks import check_node_subnets

        instance = session.get(Instance, instance_id)
        if instance is None:
            raise ValueError(f"unknown instance {instance_id}")
        check_node_subnets(session, node_id, instance)
        placement = Placement(instance_id=instance_id, node_id=node_id, role=role, weight=weight)
        session.add(placement)
        session.flush()
        _event(session, "placement.created", f"{instance_id}:{node_id}", {"role": role, "weight": weight})
    bump_revision(session, node_id, crypto)
    _bump_hops(session, instance_id, crypto)
    return placement


def create_hop_link(session: Session, hop_id, instance_id, crypto=None):
    with _transaction(session):
        hop = session.get(Node, hop_id)
        if hop is None or hop.kind != "hop":
            raise ValueError("hop link requires a hop node")
        from .renderer import active_placement

        active = active_placement(session, instance_id)
        if active is not None:
            require_backend(session.get(Node, active.node_id), hop)
        link = HopLink(hop_id=hop_id, instance_id=instance_id)
        session.add(link)
        session.flush()
        _event(session, "hop_link.created", f"{hop_id}:{instance_id}")
    bump_revision(session, hop_id, crypto)
    return link


def create_probe(session: Session, hop_id, instance_id, runner_node_id, *, crypto=None):
    with _transaction(session):
        hop = session.get(Node, hop_id)
        if hop is None or hop.kind != "hop" or not hop.hop_ip:
            raise ValueError("probe requires a hop node with hop_ip")
        if session.get(Instance, instance_id) is None:
            raise ValueError(f"unknown instance {instance_id}")
        if session.scalar(select(HopLink.id).where(
            HopLink.hop_id == hop_id, HopLink.instance_id == instance_id
        )) is None:
            raise ValueError("probe requires an existing hop link")
        runner = session.get(Node, runner_node_id)
        if runner is None or runner.kind != "awg" or not runner.enabled:
            raise ValueError("probe runner must be an enabled awg node")
        if session.scalar(select(Placement.id).where(
            Placement.instance_id == instance_id, Placement.node_id == runner_node_id
        )) is not None:
            raise ValueError("probe runner must not host the instance (it would test itself)")
        if session.scalar(select(Probe.id).where(
            Probe.hop_id == hop_id, Probe.instance_id == instance_id
        )) is not None:
            raise ValueError("probe already exists")
        peer = add_peer(session, instance_id, f"probe-{hop.name}", owner=PROBE_OWNER, crypto=crypto)
        probe = Probe(hop_id=hop_id, instance_id=instance_id, runner_node_id=runner_node_id, peer_id=peer.id)
        session.add(probe)
        session.flush()
        _event(session, "probe.created", str(probe.id),
               {"hop": hop_id, "instance": instance_id, "runner": runner_node_id})
    _bump_probe_runners(session, instance_id=instance_id, crypto=crypto)
    bump_revision(session, runner_node_id, crypto)
    return probe


def delete_probe(session: Session, probe_id, crypto=None):
    with _transaction(session):
        probe = session.get(Probe, probe_id)
        if probe is None:
            return False
        instance_id, hop_id, runner_node_id, peer_id = (
            probe.instance_id, probe.hop_id, probe.runner_node_id, probe.peer_id
        )
        session.delete(probe)
        session.flush()
        remove_peer(session, peer_id, crypto)
        _event(session, "probe.deleted", str(probe_id),
               {"hop": hop_id, "instance": instance_id, "runner": runner_node_id})
    _bump_probe_runners(session, instance_id=instance_id, crypto=crypto)
    bump_revision(session, runner_node_id, crypto)
    return True


def list_probes(session: Session):
    return session.scalars(select(Probe).order_by(Probe.id)).all()


def delete_hop_link(session: Session, hop_id, instance_id, crypto=None):
    with _transaction(session):
        link = session.scalar(select(HopLink).where(HopLink.hop_id == hop_id, HopLink.instance_id == instance_id))
        if link is None:
            return False
        session.delete(link)
        _event(session, "hop_link.deleted", f"{hop_id}:{instance_id}")
    bump_revision(session, hop_id, crypto)
    return True


def switch_active(
    session: Session, instance_id, node_id, crypto=None, *,
    actor="system", reason="publish",
):
    with _transaction(session):
        placements = session.scalars(select(Placement).where(Placement.instance_id == instance_id)).all()
        target = next((p for p in placements if p.node_id == node_id), None)
        if target is None:
            raise ValueError("node has no placement for instance")
        if any(session.get(Node, item.node_id).pinned for item in placements):
            raise ValueError("cannot switch placement while a node is pinned")
        require_instance_backend(session, instance_id, session.get(Node, node_id))
        previous = sorted((p for p in placements if p.role == "active"), key=lambda p: (-p.weight, p.node_id))
        old_node = session.get(Node, previous[0].node_id) if previous else None
        for placement in placements:
            placement.role = "active" if placement is target else "standby"
        _event(session, "instance.switched", str(instance_id),
               {"from": old_node.name if old_node else None, "to": session.get(Node, node_id).name})
    for placement in placements:
        bump_revision(session, placement.node_id, crypto, actor=actor, reason=reason)
    _bump_hops(session, instance_id, crypto, actor=actor, reason=reason)
    return target


def add_peer(session: Session, instance_id, name=None, *, owner=None, crypto=None, bypass_device_limit=False):
    crypto = _crypto(crypto)
    with _transaction(session):
        # A write lock serializes name, address and quota allocation on SQLite too.
        session.execute(update(Instance).where(Instance.id == instance_id).values(id=Instance.id))
        instance = session.get(Instance, instance_id)
        if instance is None:
            raise ValueError(f"unknown instance {instance_id}")
        private, public = generate_keypair()
        from .service_users import UserError
        names = {value.lower() for value in session.scalars(
            select(Peer.name).where(Peer.instance_id == instance_id)
        )}
        if name is None:
            digest = hashlib.sha256(public.encode("ascii")).hexdigest()
            for length in range(8, 16):
                name = digest[:length]
                if name not in names:
                    break
            else:
                raise UserError("conflict", "automatic device name exhausted")
        elif name.lower() in names:
            raise UserError("conflict", "device name exists")
        used = set(session.scalars(select(Peer.allowed_ip).where(Peer.instance_id == instance_id)).all())
        allowed_ip = next_free_peer_ip(instance.address, used)
        username = owner.strip().lstrip("@").lower() if owner and owner != PROBE_OWNER else owner
        owner_user = session.scalar(select(User).where(User.username == username)) if username and username != PROBE_OWNER else None
        if owner == PROBE_OWNER:
            from .service_users import ensure_system_user
            owner_user = ensure_system_user(session)
        elif owner and owner_user is None and re.fullmatch(r"[a-z0-9_]{1,64}", username):
            owner_user = User(username=username, role="user", config_limit=3, web_enabled=False)
            session.add(owner_user)
            session.flush()
        if owner_user is None:
            owner_user = session.scalar(select(User).where(User.role == "admin").order_by(User.id))
        if owner_user.username != "system":
            from .service_users import check_instance_access
            check_instance_access(
                session, owner_user, instance_id, check_limit=not bypass_device_limit
            )
        owner = owner_user.username if owner != PROBE_OWNER else owner
        peer = Peer(instance_id=instance_id, name=name, public_key=public,
                    private_key_enc=crypto.encrypt(private), preshared_key_enc=crypto.encrypt(generate_psk()),
                    allowed_ip=allowed_ip, owner=owner, user_id=owner_user.id)
        session.add(peer)
        session.flush()
        node_ids = session.scalars(select(Placement.node_id).where(Placement.instance_id == instance_id)).all()
        if owner != PROBE_OWNER:  # the system probe peer is invisible; probe.created covers it
            _event(session, "peer.created", str(peer.id), {"instance_id": instance_id, "allowed_ip": allowed_ip})
    for node_id in node_ids:
        bump_revision(session, node_id, crypto)
    return peer


def import_peer(session: Session, instance_id, name, *, public_key=None, private_key=None,
                preshared_key=None, allowed_ip, enabled=True, owner=None, crypto=None):
    crypto = _crypto(crypto)
    if private_key is None and public_key is None:
        raise ValueError("public_key or private_key is required")
    try:
        derived = derive_public(private_key) if private_key is not None else None
    except (ValueError, TypeError):
        raise ValueError("invalid private key") from None
    if public_key is not None and derived is not None and public_key != derived:
        raise ValueError("key mismatch")
    public_key = public_key or derived
    with _transaction(session):
        instance = session.get(Instance, instance_id)
        if instance is None:
            raise ValueError(f"unknown instance {instance_id}")
        try:
            address = ipaddress.ip_address(allowed_ip)
            network = ipaddress.ip_interface(instance.address).network
            instance_ip = ipaddress.ip_interface(instance.address).ip
            if address.version != 4 or address not in network or address in (network.network_address, network.broadcast_address, instance_ip):
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError("invalid allowed_ip") from None
        if session.scalar(select(Peer.id).where(Peer.instance_id == instance_id, Peer.allowed_ip == str(address))):
            raise ValueError("allowed_ip already exists")
        if session.scalar(select(Peer.id).where(Peer.instance_id == instance_id, Peer.public_key == public_key)):
            raise ValueError("public_key already exists")
        username = owner.strip().lstrip("@").lower() if owner and owner != PROBE_OWNER else owner
        owner_user = session.scalar(select(User).where(User.username == username)) if username and username != PROBE_OWNER else None
        if owner == PROBE_OWNER:
            from .service_users import ensure_system_user
            owner_user = ensure_system_user(session)
        elif owner and owner_user is None and re.fullmatch(r"[a-z0-9_]{1,64}", username):
            owner_user = User(username=username, role="user", config_limit=3, web_enabled=False)
            session.add(owner_user)
            session.flush()
        if owner_user is None:
            owner_user = session.scalar(select(User).where(User.role == "admin").order_by(User.id))
        if owner_user.username not in {"system"} and owner_user.role != "admin":
            from .models import UserInstanceAccess
            if session.scalar(select(UserInstanceAccess.id).where(
                UserInstanceAccess.user_id == owner_user.id,
                UserInstanceAccess.instance_id == instance_id,
            )) is None:
                session.add(UserInstanceAccess(user_id=owner_user.id, instance_id=instance_id,
                                               device_limit=owner_user.config_limit))
        owner = owner_user.username if owner != PROBE_OWNER else owner
        peer = Peer(instance_id=instance_id, name=name, public_key=public_key,
                    private_key_enc=crypto.encrypt(private_key) if private_key is not None else "",
                    preshared_key_enc=crypto.encrypt(preshared_key) if preshared_key else "",
                    allowed_ip=str(address), enabled=enabled, owner=owner, user_id=owner_user.id)
        session.add(peer)
        session.flush()
        _event(session, "peer.created", str(peer.id), {"instance_id": instance_id, "allowed_ip": peer.allowed_ip})
        node_ids = session.scalars(select(Placement.node_id).where(Placement.instance_id == instance_id)).all()
    for node_id in node_ids:
        bump_revision(session, node_id, crypto)
    return peer


def set_peer_enabled(session: Session, peer_id, enabled: bool, crypto=None):
    with _transaction(session):
        peer = session.get(Peer, peer_id)
        if peer is None:
            raise ValueError(f"unknown peer {peer_id}")
        changed = peer.enabled != enabled
        peer.enabled = enabled
        peer.updated_at = now_utc()
        node_ids = session.scalars(select(Placement.node_id).where(Placement.instance_id == peer.instance_id)).all()
        _event(session, "peer.enabled", str(peer_id), {"enabled": enabled}) if changed else None
    for node_id in node_ids:
        bump_revision(session, node_id, crypto)
    return peer


def reissue_peer_key(session: Session, peer_id, crypto=None):
    """Replace a peer's keypair (for peers imported without a private key) so a
    client config can be issued again."""
    crypto = _crypto(crypto)
    with _transaction(session):
        peer = session.get(Peer, peer_id)
        if peer is None:
            raise ValueError(f"unknown peer {peer_id}")
        private, public = generate_keypair()
        peer.private_key_enc = crypto.encrypt(private)
        peer.public_key = public
        peer.updated_at = now_utc()
        node_ids = session.scalars(select(Placement.node_id).where(Placement.instance_id == peer.instance_id)).all()
        _event(session, "peer.reissued", str(peer_id), {"instance_id": peer.instance_id})
    for node_id in node_ids:
        bump_revision(session, node_id, crypto)
    return peer


def remove_peer(session: Session, peer_id, crypto=None):
    with _transaction(session):
        peer = session.get(Peer, peer_id)
        if peer is None:
            return False
        node_ids = session.scalars(select(Placement.node_id).where(Placement.instance_id == peer.instance_id)).all()
        if peer.owner != PROBE_OWNER:
            _event(session, "peer.removed", str(peer_id), {"instance_id": peer.instance_id})
        session.delete(peer)
    for node_id in node_ids:
        bump_revision(session, node_id, crypto)
    return True


IMPORTED_PROFILE_KEY = "imported_profile"


def imported_profile(overrides):
    if IMPORTED_PROFILE_KEY not in overrides:
        return {}
    profile = overrides[IMPORTED_PROFILE_KEY]
    fields = {"address", "dns", "allowedips", "endpoint", "persistentkeepalive"}
    if (not isinstance(profile, dict) or type(profile.get("version")) is not int
            or profile["version"] != 1 or set(profile) - (fields | {"version"})
            or any(not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value)
                   for key, value in profile.items() if key != "version")):
        raise ValueError("invalid imported profile overrides")
    if "address" in profile:
        try:
            ipaddress.ip_interface(profile["address"])
        except ValueError:
            raise ValueError("invalid imported profile address") from None
    for key in ("allowedips", "dns"):
        if key not in profile:
            continue
        entries = profile[key].split(",")
        try:
            if any(not entry.strip() for entry in entries):
                raise ValueError
            for entry in entries:
                value = entry.strip()
                if key == "allowedips":
                    if "/" not in value:
                        raise ValueError
                    ipaddress.ip_network(value, strict=False)
                else:
                    try:
                        ipaddress.ip_address(value)
                    except ValueError:
                        if validate_endpoint_host(value) != value or ":" in value:
                            raise ValueError
        except ValueError:
            raise ValueError(f"invalid imported profile {key}") from None
    if "endpoint" in profile:
        endpoint = profile["endpoint"]
        try:
            if endpoint.startswith("["):
                match = re.fullmatch(r"\[([^]]+)\]:([0-9]+)", endpoint)
                if not match or ipaddress.ip_address(match[1]).version != 6:
                    raise ValueError
                port = match[2]
            else:
                host, port = endpoint.rsplit(":", 1)
                if ":" in host or validate_endpoint_host(host) != host:
                    raise ValueError
            if not re.fullmatch(r"[0-9]+", port) or not 1 <= int(port) <= 65535:
                raise ValueError
        except (ValueError, TypeError):
            raise ValueError("invalid imported profile endpoint") from None
    if "persistentkeepalive" in profile:
        value = profile["persistentkeepalive"]
        if not re.fullmatch(r"[0-9]+", value) or int(value) > 65535:
            raise ValueError("invalid imported profile persistentkeepalive")
    return profile


def validate_imported_transport(overrides, server, defaults, mtu, version):
    if IMPORTED_PROFILE_KEY not in overrides:
        return
    imported_profile(overrides)
    effective = {**server, **(defaults or {}), **overrides}
    if "mtu" in overrides and (type(overrides["mtu"]) is not int or not 68 <= overrides["mtu"] <= 65535):
        raise ValueError("invalid imported profile mtu")
    # S and H define the shared wire format; client-only junk and CPS may differ.
    for key in (f"{prefix}{i}" for prefix in ("s", "h") for i in range(1, 5)):
        if key in overrides and (key not in server or str(overrides[key]) != str(server[key])):
            raise ValueError("imported profile transport mismatch")
    for key in (f"s{i}" for i in range(1, 5)):
        if key in effective:
            value = effective[key]
            if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
                effective[key] = int(value)
    for key in ("jc", "jmin", "jmax"):
        if key in effective and (type(effective[key]) is not int or not 0 <= effective[key] <= 65535):
            raise ValueError("invalid imported profile transport")
    if "jc" in effective and effective["jc"] > 15:
        raise ValueError("invalid imported profile transport")
    if "jmin" in effective and "jmax" in effective and effective["jmin"] >= effective["jmax"]:
        raise ValueError("invalid imported profile transport")
    cps = {f"i{i}": effective.get(f"i{i}", "") for i in range(1, 6)}
    if any(not isinstance(value, str) for value in cps.values()):
        raise ValueError("invalid imported profile CPS")
    if validate_cps_chain(cps) or any("<c>" in value for value in cps.values()):
        raise ValueError("invalid imported profile CPS")
    required = {"jc", "jmin", "jmax", *[f"{prefix}{i}" for prefix in ("s", "h") for i in range(1, 5)]}
    if required <= effective.keys():
        try:
            errors = validate_obfuscation(effective, mtu=effective.get("mtu", mtu) or 1500, version=version)
        except (TypeError, ValueError):
            errors = True
        if errors:
            raise ValueError("invalid imported profile transport")


def render_client_config(session: Session, peer_id, endpoint_host=None, *, dns=None, crypto=None) -> str:
    peer = session.get(Peer, peer_id)
    if peer is None or not peer.enabled:
        raise ValueError("peer not found or disabled")
    if not peer.private_key_enc:
        raise ValueError("peer has no stored private key")
    instance = session.get(Instance, peer.instance_id)
    endpoint_host = instance.endpoint_host or endpoint_host
    c = _crypto(crypto)
    o = {**instance.obfuscation, **(instance.client_defaults or {}),
         **(peer.client_overrides or {})}
    profile = imported_profile(peer.client_overrides or {})
    validate_imported_transport(peer.client_overrides or {}, instance.obfuscation,
                                instance.client_defaults, instance.mtu, instance.awg_version)
    if "address" in profile and str(ipaddress.ip_interface(profile["address"]).ip) != peer.allowed_ip:
        raise ValueError("imported profile address does not match peer")
    endpoint_host = profile.get("endpoint", endpoint_host)
    if not endpoint_host:
        raise ValueError("endpoint_host is required")
    dns = profile.get("dns", instance.client_dns) if dns is None else dns
    lines = ["[Interface]", f"PrivateKey = {c.decrypt(peer.private_key_enc)}",
             f"Address = {peer.allowed_ip}/32" if ":" not in peer.allowed_ip else f"Address = {peer.allowed_ip}/128"]
    if "address" in profile:
        lines[2] = "Address = " + profile["address"]
    if dns:
        lines.append(f"DNS = {dns}")
    mtu = o.get("mtu", instance.mtu)
    if mtu is not None:
        lines.append(f"MTU = {mtu}")
    names = {"jc": "Jc", "jmin": "Jmin", "jmax": "Jmax", **{f"s{i}": f"S{i}" for i in range(1, 5)},
             **{f"h{i}": f"H{i}" for i in range(1, 5)}, **{f"i{i}": f"I{i}" for i in range(1, 6)}}
    lines.extend(f"{label} = {o[key]}" for key, label in names.items() if key in o and o[key] != "")
    config_names = {"header_protection_key": "HeaderProtectionKey", "content_padding_addition": "ContentPaddingAddition",
                    "rekey_after_time": "RekeyAfterTime", "rekey_timeout": "RekeyTimeout",
                    "reject_after_time": "RejectAfterTime", "keepalive_timeout": "KeepaliveTimeout",
                    "max_handshake_attempts": "MaxHandshakeAttempts"}
    lines.extend(f"{label} = {o[key]}" for key, label in config_names.items() if key in o and o[key] != "")
    if o.get("random_trailers") or o.get("disable_cookies") or (
        (instance.client_defaults or peer.client_overrides) and
        ("random_trailers" in o or "disable_cookies" in o)
    ):
        lines.extend((f"RandomTrailers = {int(bool(o.get('random_trailers')))}",
                      f"DisableCookies = {int(bool(o.get('disable_cookies')))}"))
    lines.extend(["", "[Peer]", f"PublicKey = {instance.public_key}"])
    if peer.preshared_key_enc:
        lines.append(f"PresharedKey = {c.decrypt(peer.preshared_key_enc)}")
    endpoint_has_port = endpoint_host.rsplit(":", 1)[-1].isdigit() and (
        endpoint_host.count(":") == 1 or endpoint_host.startswith("[")
    )
    endpoint = endpoint_host if endpoint_has_port else f"{endpoint_host}:{instance.listen_port}"
    lines.extend([f"AllowedIPs = {profile.get('allowedips', instance.client_allowed_ips or '0.0.0.0/0')}", f"Endpoint = {endpoint}",
                  f"PersistentKeepalive = {profile.get('persistentkeepalive', instance.client_keepalive if instance.client_keepalive is not None else 25)}", ""])
    return "\n".join(lines)
