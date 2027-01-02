"""Declarative, transactional bootstrap configuration."""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

import asyncssh
import yaml
from sqlalchemy import select

from . import service, service_users, settings_store
from .models import BootstrapManaged, BotUser, HopLink, Instance, Node, Placement, Setting
from .provision import ProvisionError, validate_options
from .settings_registry import REGISTRY

log = logging.getLogger("wgoctopus.bootstrap")


class BootstrapError(ValueError):
    def __init__(self, errors):
        self.errors = sorted(set(errors))
        super().__init__("; ".join(self.errors))


class _DryRunRollback(Exception):
    pass


@dataclass
class Report:
    created: dict = field(default_factory=dict)
    updated: dict = field(default_factory=dict)
    unchanged: dict = field(default_factory=dict)
    pruned: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)


SCHEMA = {
    "settings": {"prune", "values"}, "instances": {"name", "listen_port", "address", "awg_version", "cps_profile", "intensity", "mtu", "egress_interface", "snat_ip", "endpoint_host", "client_dns", "client_keepalive", "client_allowed_ips"},
    "nodes": {"name", "kind", "mgmt_mode", "ssh", "agent_port", "agent_token", "pull_public_key", "egress_interface", "snat_ip", "backend_ip", "wan_interface", "hop_ip", "enabled", "protected", "provision", "addresses"},
    "placements": {"instance", "node", "role", "weight"}, "hop_links": {"hop", "instance"},
    "users": {"username", "role", "config_limit"},
}


def load_yaml(text):
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        raise BootstrapError(["/"]) from None


def _keys(item, allowed, path, errors, required=()):
    if not isinstance(item, dict):
        errors.append(path); return
    errors.extend(f"{path}/{key}" for key in item if key not in allowed)
    errors.extend(f"{path}/{key}" for key in required if key not in item)


def _validate_setting_values(values, errors):
    if not isinstance(values, dict):
        errors.append("/settings/values"); return
    for key, value in values.items():
        p = f"/settings/values/{key}"
        spec = REGISTRY.get(key) if isinstance(key, str) else None
        if spec is None: errors.append(f"{p}: unknown setting")
        elif spec.cls == "A": errors.append(f"{p}: environment-only setting cannot be seeded")
        elif spec.secret:
            if not (isinstance(value, dict) and set(value) in ({"env"}, {"file"}) and isinstance(next(iter(value.values())), str)):
                errors.append(f"{p}: secret must be given as {{env: NAME}} or {{file: PATH}}, not a literal")
        elif isinstance(value, (dict, type(None))) or (isinstance(value, list) and not all(isinstance(i, (str, int)) and not isinstance(i, bool) for i in value)):
            errors.append(f"{p}: invalid value type")
        else:
            try: settings_store.validate_value(spec, value)
            except ValueError as exc: errors.append(f"{p}: {exc}")


def _seed_settings(session, values, crypto, env, report):
    """Insert each key only when no row exists; edits made later through the UI/API own the row."""
    seeded = []
    if not values:
        return seeded
    for key, value in values.items():
        spec = REGISTRY[key]
        if session.get(Setting, key) is not None:
            report.unchanged.setdefault("settings", []).append(key); continue
        if spec.secret:
            if crypto is None:
                report.warnings.append(f"settings/{key}: skipped, no master key available"); log.warning("bootstrap setting %s skipped: no master key available", key); continue
            value = _secret(value, f"/settings/values/{key}")
        try:
            with session.begin_nested():
                settings_store.set_value(session, spec, value, "bootstrap", source="bootstrap", crypto=crypto, env=env)
        except settings_store.Locked:
            report.warnings.append(f"settings/{key}: skipped, set by environment"); log.warning("bootstrap setting %s skipped: set by environment", key); continue
        except ValueError as exc:
            raise BootstrapError([f"/settings/values/{key}: {exc}"]) from None
        report.created.setdefault("settings", []).append(key); seeded.append(key)
    return seeded


def validate(document):
    errors = []
    _keys(document, {"version", *SCHEMA}, "", errors, ("version",))
    if not isinstance(document, dict):
        raise BootstrapError(errors)
    if document.get("version") != 1: errors.append("/version")
    if "settings" in document:
        _keys(document["settings"], SCHEMA["settings"], "/settings", errors)
        if isinstance(document["settings"], dict):
            if "prune" in document["settings"] and not isinstance(document["settings"]["prune"], bool): errors.append("/settings/prune")
            if "values" in document["settings"]: _validate_setting_values(document["settings"]["values"], errors)
    collections = {key: document.get(key, []) for key in SCHEMA if key != "settings"}
    for key, rows in collections.items():
        if not isinstance(rows, list): errors.append(f"/{key}"); continue
        required = {"instances": ("name", "listen_port", "address"), "nodes": ("name", "ssh"), "placements": ("instance", "node"), "hop_links": ("hop", "instance"), "users": ("username",)}[key]
        seen = set()
        for i, row in enumerate(rows):
            p = f"/{key}/{i}"
            _keys(row, SCHEMA[key], p, errors, required)
            if isinstance(row, dict):
                ident = row.get("name", row.get("username"))
                if key in {"instances", "nodes", "users"} and ident in seen: errors.append(p + "/name")
                seen.add(ident)
                if key == "nodes":
                    ssh = row.get("ssh", {})
                    _keys(ssh, {"host", "port", "user", "password", "private_key", "public_key"}, p+"/ssh", errors, ("host", "user"))
                    if isinstance(ssh, dict) and "public_key" in ssh:
                        try: _public_key(ssh["public_key"], f"{p}/ssh/public_key")
                        except BootstrapError as exc: errors.extend(exc.errors)
                    for credential in ("password", "private_key"):
                        value = ssh.get(credential) if isinstance(ssh, dict) else None
                        if isinstance(value, dict) and (
                            set(value) not in ({"env"}, {"file"})
                            or not isinstance(next(iter(value.values()), None), str)
                        ):
                            errors.append(f"{p}/ssh/{credential}")
                        if credential == "private_key" and value is not None and not isinstance(value, dict):
                            try: asyncssh.import_private_key(value)
                            except (ValueError, asyncssh.Error, TypeError): errors.append(f"{p}/ssh/private_key")
                    token = row.get("agent_token")
                    if isinstance(token, dict) and (set(token) not in ({"env"}, {"file"}) or not isinstance(next(iter(token.values()), None), str)): errors.append(p+"/agent_token")
                    if row.get("kind", "awg") not in {"awg", "hop"}: errors.append(p+"/kind")
                    if row.get("mgmt_mode", "push") not in {"push", "pull", "auto"}: errors.append(p+"/mgmt_mode")
                    if "protected" in row and not isinstance(row["protected"], bool): errors.append(p+"/protected")
                    if "provision" in row:
                        try: validate_options(row["provision"])
                        except ProvisionError: errors.append(p+"/provision")
                if key == "instances":
                    if row.get("awg_version", "2.0") not in {"2.0", "3.0", "3.1"}: errors.append(p+"/awg_version")
                    if row.get("cps_profile") not in (None, "none", "quic_initial", "tls_client_hello", "dns_query", "wireguard_noise", "sip", "random"): errors.append(p+"/cps_profile")
                if key == "placements" and row.get("role", "active") not in {"active", "standby"}: errors.append(p+"/role")
                if key == "users" and row.get("role", "user") not in {"admin", "user"}: errors.append(p+"/role")
    inames = {r.get("name") for r in collections["instances"] if isinstance(r, dict)}
    nodes = {r.get("name"): r for r in collections["nodes"] if isinstance(r, dict)}
    nrefs = set()
    for i, row in enumerate(collections["placements"] if isinstance(collections["placements"], list) else []):
        if not isinstance(row, dict): continue
        if row.get("instance") not in inames: errors.append(f"/placements/{i}/instance")
        if row.get("node") not in nodes or nodes[row["node"]].get("kind", "awg") != "awg": errors.append(f"/placements/{i}/node")
        key=(row.get("instance"),row.get("node"))
        if key in nrefs: errors.append(f"/placements/{i}")
        nrefs.add(key)
    hrefs=set()
    for i,row in enumerate(collections["hop_links"] if isinstance(collections["hop_links"],list) else []):
        if not isinstance(row,dict): continue
        if row.get("hop") not in nodes or (row.get("hop") in nodes and nodes[row["hop"]].get("kind", "awg") != "hop"): errors.append(f"/hop_links/{i}/hop")
        if row.get("instance") not in inames: errors.append(f"/hop_links/{i}/instance")
        key=(row.get("hop"),row.get("instance"))
        if key in hrefs: errors.append(f"/hop_links/{i}")
        hrefs.add(key)
    if errors: raise BootstrapError(errors)
    return document


def _secret(value, path="/nodes/agent_token"):
    if not isinstance(value, dict): return value
    kind, name = next(iter(value.items()))
    try: return os.environ[name] if kind == "env" else Path(name).read_text().strip()
    except (KeyError, OSError): raise BootstrapError([f"{path}/{kind}/{name}"]) from None


def _public_key(value, path):
    if value is None:
        return None
    try:
        if "\n" in value or "\r" in value:
            raise ValueError
        return " ".join(asyncssh.import_public_key(value).export_public_key().decode().split()[:2])
    except (ValueError, asyncssh.Error, TypeError):
        raise BootstrapError([path]) from None


def apply_bootstrap(session_factory, document, *, crypto, dry_run=False, live=None):
    document = validate(document)
    report = Report()
    categories = {k: document.get(k, []) for k in ("instances", "nodes", "placements", "hop_links", "users")}
    seeded = []
    with session_factory() as session:
        try:
            with session.begin():
                if session.get_bind().dialect.name == "sqlite":
                    # pysqlite does not BEGIN before SAVEPOINT; open a real transaction so that
                    # nested service transactions, dry runs and failures roll back atomically.
                    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
                ids = {}
                for kind in ("instances", "nodes", "users"):
                    model = {"instances": Instance, "nodes": Node, "users": BotUser}[kind]
                    for row in categories[kind]:
                        name = row.get("name", row.get("username")); existing = session.scalar(select(model).where(getattr(model, "name", getattr(model, "username", None)) == name))
                        if existing is None:
                            if kind == "instances":
                                params={k:v for k,v in row.items() if k not in {"name","listen_port","address"}}
                                for key in ("client_dns", "client_allowed_ips"):
                                    if isinstance(params.get(key), list): params[key] = ", ".join(params[key])
                                obj=service.create_instance(session,name,row["listen_port"],row["address"],crypto=crypto,**params)
                            elif kind == "nodes":
                                ssh=row.get("ssh",{}); obj=service.create_node(session,name,ssh.get("host","-"),ssh.get("user","pull"),ssh_port=ssh.get("port",22),mgmt_mode=row.get("mgmt_mode","push"),agent_port=row.get("agent_port",18080),agent_token=_secret(row["agent_token"]) if row.get("agent_token") is not None else None,ssh_private_key=_secret(ssh["private_key"], f"/nodes/{name}/ssh/private_key") if ssh.get("private_key") is not None else None,ssh_public_key=ssh.get("public_key"),ssh_password=_secret(ssh["password"], f"/nodes/{name}/ssh/password") if ssh.get("password") is not None else None,kind=row.get("kind","awg"),pull_public_key=row.get("pull_public_key"),egress_interface=row.get("egress_interface"),snat_ip=row.get("snat_ip"),backend_ip=row.get("backend_ip"),wan_interface=row.get("wan_interface"),hop_ip=row.get("hop_ip"),enabled=row.get("enabled",True),protected=row.get("protected",False),provision_options=row.get("provision"),crypto=crypto,addresses=row.get("addresses"))
                            else:
                                obj=service_users.ensure_admin(session,name) if row.get("role","user")=="admin" else service_users.ensure_user(session,name,config_limit=row.get("config_limit",3))
                            report.created.setdefault(kind,[]).append(name)
                            session.add(BootstrapManaged(kind=kind,name=name))
                        else:
                            changed=False
                            if kind == "instances":
                                for key in ("listen_port","address"):
                                    if key in row and getattr(existing,key) != row[key]: raise BootstrapError([f"/instances/{name}/{key}: cannot change via bootstrap"])
                                for key in ("mtu","egress_interface","snat_ip","endpoint_host","client_dns","client_keepalive","client_allowed_ips"):
                                    if key in row:
                                        value = ", ".join(row[key]) if key == "client_dns" and isinstance(row[key],list) else row[key]
                                        value = service.validate_client_dns(value) if key=="client_dns" else service.validate_client_allowed_ips(value) if key=="client_allowed_ips" else service.validate_endpoint_host(value) if key=="endpoint_host" else value
                                        if getattr(existing,key)!=value: setattr(existing,key,value); changed=True
                                if changed:
                                    for nid in session.scalars(select(Placement.node_id).where(Placement.instance_id==existing.id)): service.bump_revision(session,nid,crypto)
                                    service._bump_hops(session,existing.id,crypto)
                            elif kind == "nodes":
                                for key, attr in (("protected", "protected"), ("provision", "provision_options")):
                                    if key in row:
                                        value = row[key]
                                        if key == "provision":
                                            value = dict(value or {})
                                            value.setdefault("method", (existing.provision_options or {}).get("method", "docker"))
                                        if getattr(existing, attr) != value: setattr(existing, attr, value); changed=True
                                ssh = row.get("ssh", {})
                                for key, attr, secret in (("host", "ssh_host", False), ("port", "ssh_port", False),
                                                          ("user", "ssh_user", False), ("public_key", "ssh_public_key", False),
                                                          ("password", "ssh_password_enc", True), ("private_key", "ssh_private_key_enc", True)):
                                    if key in ssh:
                                        value = _secret(ssh[key], f"/nodes/{name}/ssh/{key}") if secret else ssh[key]
                                        if key == "public_key":
                                            value = _public_key(value, f"/nodes/{name}/ssh/{key}")
                                        if secret:
                                            current = getattr(existing, attr)
                                            if value and (not current or crypto.decrypt(current) != value):
                                                value = crypto.encrypt(value)
                                            elif not value:
                                                value = None
                                            else:
                                                value = current
                                        if getattr(existing, attr) != value:
                                            setattr(existing, attr, value); changed=True
                            elif kind == "users":
                                if "config_limit" in row and existing.config_limit != row["config_limit"]: existing.config_limit=row["config_limit"]; changed=True
                                if "role" in row and existing.role != row["role"]: existing.role=row["role"]; changed=True
                            if changed: report.updated.setdefault(kind,[]).append(name)
                            else: report.unchanged.setdefault(kind,[]).append(name)
                        ids.setdefault(kind,{})[name]=obj if existing is None else existing
                for row in categories["placements"]:
                    inst=ids["instances"].get(row["instance"]) or session.scalar(select(Instance).where(Instance.name==row["instance"]))
                    node=ids["nodes"].get(row["node"]) or session.scalar(select(Node).where(Node.name==row["node"]))
                    p=session.scalar(select(Placement).where(Placement.instance_id==inst.id,Placement.node_id==node.id))
                    if p is None: service.place(session,inst.id,node.id,row.get("role","active"),row.get("weight",1),crypto); report.created.setdefault("placements",[]).append(f"{row['instance']}:{row['node']}")
                    elif (p.role,p.weight)!=(row.get("role","active"),row.get("weight",1)):
                        p.role,p.weight=row.get("role","active"),row.get("weight",1); session.flush(); service.bump_revision(session,node.id,crypto); service._bump_hops(session,inst.id,crypto); report.updated.setdefault("placements",[]).append(f"{row['instance']}:{row['node']}")
                    else: report.unchanged.setdefault("placements",[]).append(f"{row['instance']}:{row['node']}")
                for row in categories["hop_links"]:
                    inst=session.scalar(select(Instance).where(Instance.name==row["instance"])); hop=session.scalar(select(Node).where(Node.name==row["hop"]))
                    exists=session.scalar(select(HopLink.id).where(HopLink.instance_id==inst.id,HopLink.hop_id==hop.id))
                    if exists: report.unchanged.setdefault("hop_links",[]).append(f"{row['hop']}:{row['instance']}")
                    else: service.create_hop_link(session,hop.id,inst.id,crypto); report.created.setdefault("hop_links",[]).append(f"{row['hop']}:{row['instance']}")
                seeded = _seed_settings(session, document.get("settings", {}).get("values", {}), crypto, getattr(live, "_env", None), report)
                if document.get("settings",{}).get("prune"):
                    keep={k:{r.get("name",r.get("username")) for r in categories[k]} for k in ("instances","nodes","users")}
                    for managed in session.scalars(select(BootstrapManaged)).all():
                        if managed.name not in keep.get(managed.kind,set()):
                            obj=session.scalar(select({"instances":Instance,"nodes":Node,"users":BotUser}[managed.kind]).where(getattr({"instances":Instance,"nodes":Node,"users":BotUser}[managed.kind],"name",getattr(BotUser,"username",None))==managed.name))
                            if obj is not None: session.delete(obj); report.pruned.setdefault(managed.kind,[]).append(managed.name)
                            session.delete(managed)
                if dry_run: raise _DryRunRollback
        except _DryRunRollback:
            session.rollback()
        except Exception:
            session.rollback(); raise
    if seeded and not dry_run and live is not None:
        live.reload()
    return report
