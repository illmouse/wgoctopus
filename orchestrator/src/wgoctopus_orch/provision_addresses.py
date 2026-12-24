# ruff: noqa: C408
"""Provisioning step 'addresses': verify node IPs on the host and add missing static ones.

Only ever ADDS addresses. Existing addresses, DHCP configuration and files not owned by wgoctopus are never
modified or removed. Persistence goes to a wgoctopus-owned file/drop-in per network manager; when no safe
persistent route exists the address is added live (`ip addr add`) with a warning that it won't survive reboot.
"""
import ipaddress
import json
import re
import shlex

from sqlalchemy import select, update

from .models import NodeAddress
from .provision import ProvisionError

FOREVER = 4294967295
OWNED = "# Managed by wgoctopus. Only adds addresses; edits are overwritten.\n"
NETPLAN_FILE = "/etc/netplan/90-wgoctopus-addresses.yaml"
IFUPDOWN_FILE = "/etc/network/interfaces.d/wgoctopus-addresses"
NETWORKD_DIR = "/etc/systemd/network"
IFACE_RE = re.compile(r"[A-Za-z0-9_=+.:@-]{1,15}")
ALIAS_PREFIX = "wgo"


def norm(address):
    try:
        return str(ipaddress.ip_address(str(address).strip()))
    except ValueError:
        return str(address)


def parse_json(text):
    """`ip -j addr show` -> [{iface, address, prefix, family, dynamic, scope}]."""
    out = []
    for link in json.loads(text):
        for a in link.get("addr_info", []):
            life = a.get("valid_life_time", FOREVER)
            out.append(dict(iface=link["ifname"], address=norm(a["local"]), prefix=a.get("prefixlen"),
                            family=a.get("family"), dynamic=bool(a.get("dynamic")) or life != FOREVER,
                            scope=a.get("scope", "global")))
    return out


_LINE = re.compile(r"^\d+:\s+(\S+?)(?:@\S+)?\s+(inet6?)\s+(\S+)/(\d+)(.*)$")


def parse_oneline(text):
    """Fallback for `ip -o addr show` (no JSON support)."""
    out = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        iface, fam, addr, prefix, rest = m.groups()
        scope = (re.search(r"scope (\S+)", rest) or [None, "global"])[1]
        life = re.search(r"valid_lft (\S+)", rest)
        dynamic = bool(re.search(r"\bdynamic\b", rest)) or bool(life and life.group(1) != "forever")
        out.append(dict(iface=iface, address=norm(addr), prefix=int(prefix), family=fam, dynamic=dynamic, scope=scope))
    return out


async def scan(ex):
    res = await ex.run("ip -j addr show", check=False)
    if res.rc == 0:
        try:
            return parse_json(res.out)
        except (ValueError, KeyError, TypeError):
            pass
    return parse_oneline((await ex.run("ip -o addr show")).out)


async def default_iface(ex, family):
    cmd = "ip -j route get 1.1.1.1" if family == "inet" else "ip -j -6 route get 2606:4700:4700::1111"
    res = await ex.run(cmd, check=False)
    if res.rc == 0:
        try:
            dev = json.loads(res.out)[0].get("dev")
        except (ValueError, IndexError, AttributeError):
            dev = None
        if dev:
            return dev
    res = await ex.run(cmd.replace("-j ", ""), check=False)
    m = re.search(r"\bdev (\S+)", res.out)
    return m.group(1) if m else None


def family_of(address):
    return "inet6" if ":" in address else "inet"


def reconcile(rows, found):
    """Pure compare. rows: dicts(id,address,prefix_len,interface,mode). Returns (updates, missing_rows, warnings)."""
    by_addr = {f["address"]: f for f in found}
    updates, missing, warnings = {}, [], []
    for row in rows:
        f = by_addr.get(norm(row["address"]))
        if f is None:
            missing.append(row)
            continue
        ch = {"state": "present"}
        if not row["interface"]:
            ch["interface"] = f["iface"]
        if row["prefix_len"] is None:
            ch["prefix_len"] = f["prefix"]
        if f["dynamic"] and row["mode"] != "dynamic":
            ch["mode"] = "dynamic"
            warnings.append(f"{row['address']} is DHCP/dynamically assigned on {f['iface']}; marked dynamic and will not be managed")
        updates[row["id"]] = ch
    return updates, missing, warnings


def _own_entries(text, pattern):
    return {m.groups() for m in re.finditer(pattern, text, re.MULTILINE)}


def render_netplan(plan):
    """plan: {iface: ["addr/prefix", ...]} -> deterministic YAML (additive 'addresses' merge with other netplan files)."""
    lines = [OWNED.rstrip("\n"), "network:", "  version: 2", "  ethernets:"]
    for iface in sorted(plan):
        lines += [f"    {iface}:", "      addresses:"] + [f'      - "{a}"' for a in sorted(plan[iface])]
    return "\n".join(lines) + "\n"


def render_networkd(items):
    return OWNED + "[Network]\n" + "".join(f"Address={a}\n" for a in sorted(items))


def render_ifupdown(plan):
    """Alias stanzas with up/down hooks (bare `up` lines outside an iface stanza are invalid in interfaces(5))."""
    out, n = [OWNED], 0
    for iface in sorted(plan):
        for a in sorted(plan[iface]):
            n += 1
            name = f"{iface}:{ALIAS_PREFIX}{n}"
            out.append(f"auto {name}\niface {name} {'inet6' if ':' in a else 'inet'} manual\n"
                       f"    up ip addr add {a} dev {iface} || true\n"
                       f"    down ip addr del {a} dev {iface} || true\n")
    return "\n".join(out)


async def _read(ex, path):
    return (await ex.run(f"cat {shlex.quote(path)} 2>/dev/null", check=False)).out


async def _write(ex, path, text):
    await ex.run(f"tee {shlex.quote(path)} >/dev/null", stdin=text.encode())
    await ex.run(f"chmod 600 {shlex.quote(path)}")


async def detect_manager(ex):
    checks = (("netplan", "test -d /etc/netplan && command -v netplan >/dev/null 2>&1"),
              ("networkd", "systemctl is-active --quiet systemd-networkd"),
              ("ifupdown", "test -f /etc/network/interfaces && command -v ifup >/dev/null 2>&1"),
              ("networkmanager", "command -v nmcli >/dev/null 2>&1 && nmcli -t -f RUNNING general | grep -qx running"))
    for name, cmd in checks:
        if (await ex.run(cmd, check=False)).rc == 0:
            return name
    return None


def _esc(name):
    return re.sub(r"([.+])", r"\\\1", name)


async def _persist_netplan(ex, plan, warn):
    ok = {}
    for iface, adds in plan.items():
        # Only touch interfaces already defined by other netplan files: a new definition could take the iface
        # over from another manager (and drop its DHCP lease).
        defined = await ex.run(
            f"grep -lsE -e {shlex.quote('^[[:space:]]+' + _esc(iface) + ':[[:space:]]*$')} /etc/netplan/*.yaml "
            "| grep -v 90-wgoctopus-addresses.yaml", check=False)
        if defined.rc == 0:
            ok[iface] = adds
        else:
            warn(f"{iface} is not defined in any other netplan file; not writing netplan config")
    if not ok:
        return set()
    old = await _read(ex, NETPLAN_FILE)
    merged = {i: set(a) for i, a in ok.items()}
    cur = None
    for line in old.splitlines():
        if m := re.match(r"^    (\S+):$", line):
            cur = m.group(1)
        elif cur and (m := re.match(r'^      - "(.+)"$', line)):
            merged.setdefault(cur, set()).add(m.group(1))
    await _write(ex, NETPLAN_FILE, render_netplan({i: sorted(a) for i, a in merged.items()}))
    if (await ex.run("netplan generate", check=False)).rc != 0:
        if old:
            await _write(ex, NETPLAN_FILE, old)
        else:
            await ex.run(f"rm -f {NETPLAN_FILE}")
        warn("netplan generate rejected the configuration; wgoctopus file rolled back")
        return set()
    if (await ex.run("netplan apply", check=False, timeout=60)).rc != 0:
        warn("netplan apply failed; configuration is written but may not be active")
    return set(ok)


async def _persist_networkd(ex, plan, warn):
    done = set()
    for iface, adds in plan.items():
        res = await ex.run(f"grep -lE -e {shlex.quote('^[[:space:]]*Name=' + _esc(iface) + '[[:space:]]*$')} "
                           f"{NETWORKD_DIR}/*.network 2>/dev/null | head -n 1", check=False)
        net = res.out.strip()
        if not re.fullmatch(re.escape(NETWORKD_DIR) + r"/[A-Za-z0-9_.-]+\.network", net):
            warn(f"no exact systemd-networkd .network file matches {iface}; not writing config")
            continue
        path = f"{net}.d/90-wgoctopus.conf"
        old = await _read(ex, path)
        items = set(adds) | {m for (m,) in _own_entries(old, r"^Address=(\S+)$")}
        await ex.run(f"mkdir -p {shlex.quote(net + '.d')}")
        await _write(ex, path, render_networkd(items))
        done.add(iface)
    if done and (await ex.run("networkctl reload", check=False)).rc != 0:
        warn("networkctl reload failed; configuration is written but may not be active")
    return done


async def _persist_ifupdown(ex, plan, warn):
    if (await ex.run("grep -qE '^source(-directory)?[[:space:]]+/etc/network/interfaces.d' /etc/network/interfaces",
                     check=False)).rc != 0:
        warn("/etc/network/interfaces does not source interfaces.d; not writing config")
        return set()
    old = await _read(ex, IFUPDOWN_FILE)
    merged = {i: set(a) for i, a in plan.items()}
    for addr, iface in _own_entries(old, r"^\s+up ip addr add (\S+) dev (\S+) \|\| true$"):
        merged.setdefault(iface, set()).add(addr)
    await _write(ex, IFUPDOWN_FILE, render_ifupdown({i: sorted(a) for i, a in merged.items()}))
    return set(plan)


async def _persist_nm(ex, plan, warn):
    done = set()
    for iface, adds in plan.items():
        con = (await ex.run(f"nmcli -g GENERAL.CONNECTION device show {shlex.quote(iface)}", check=False)).out.strip()
        if not con or con == "--":
            warn(f"no NetworkManager connection is active on {iface}; not writing config")
            continue
        for a in adds:
            key = "ipv6" if ":" in a else "ipv4"
            await ex.run(f"nmcli connection modify {shlex.quote(con)} +{key}.addresses {shlex.quote(a)}")
        if (await ex.run(f"nmcli device reapply {shlex.quote(iface)}", check=False)).rc != 0:
            warn(f"nmcli device reapply {iface} failed; connection updated but may not be active")
        done.add(iface)
    return done


PERSIST = {"netplan": _persist_netplan, "networkd": _persist_networkd,
           "ifupdown": _persist_ifupdown, "networkmanager": _persist_nm}


def _rows(ctx_or_sf, node_id):
    with ctx_or_sf() as s:
        return [dict(id=a.id, node_id=a.node_id, address=a.address, prefix_len=a.prefix_len, interface=a.interface, mode=a.mode,
                     state=a.state, gateway=a.gateway, source=a.source) for a in s.scalars(
            select(NodeAddress).where(NodeAddress.node_id == node_id).order_by(NodeAddress.id))]


def _save(sf, updates, checkpoint=None, expected=None, reject_active=False, scan_node_snapshot=None):
    with sf.begin() as s:
        def apply():
            for rid, ch in updates.items():
                if expected is not None:
                    original = expected[rid]
                    conditions = [NodeAddress.id == rid]
                    conditions.extend(getattr(NodeAddress, key) == original[key] for key in
                                      ("node_id", "address", "prefix_len", "interface", "mode", "state", "gateway", "source"))
                    result = s.execute(update(NodeAddress).where(*conditions).values(**ch))
                    if result.rowcount != 1:
                        raise ProvisionError("address configuration changed during scan; retry")
                else:
                    row = s.get(NodeAddress, rid)
                    for k, v in ch.items():
                        setattr(row, k, v)
        if checkpoint:
            checkpoint(s, apply)
        else:
            if reject_active:
                from .models import Node
                from .service import lock_network_edit
                lock_network_edit(s, scan_node_snapshot.id)
                node = s.get(Node, scan_node_snapshot.id)
                fields = ("ssh_host", "ssh_port", "ssh_user", "mgmt_mode", "ssh_private_key_enc",
                          "ssh_public_key", "ssh_password_enc")
                if node is None or any(getattr(node, key) != getattr(scan_node_snapshot, key) for key in fields):
                    raise ProvisionError("node connection changed during scan; retry")
                current_ids = set(s.scalars(select(NodeAddress.id).where(NodeAddress.node_id == node.id)))
                if current_ids != set(expected):
                    raise ProvisionError("address configuration changed during scan; retry")
            apply()


def _mgmt_iface(node, found):
    host = norm(getattr(node, "ssh_host", "") or "")
    return next((f["iface"] for f in found if f["address"] == host), None)


async def addresses(ctx):
    sf = ctx.session_factory
    rows = [r for r in _rows(sf, ctx.node.id)] if sf is not None and getattr(ctx.node, "id", None) is not None else []
    if not rows:
        ctx.log("no addresses registered")
        return "skipped"
    ex, warn = ctx.executor, lambda m: ctx.log("warning: " + m)
    found = await scan(ex)
    updates, missing, warnings = reconcile(rows, found)
    for w in warnings:
        warn(w)
    errors = []
    add_rows = []
    for r in missing:
        if r["mode"] == "static":
            add_rows.append(r)
        else:
            updates[r["id"]] = {"state": "missing"}
            warn(f"{r['address']} ({r['mode']}) is absent on the node and is not managed by wgoctopus")
    mgmt = _mgmt_iface(ctx.node, found)
    plan, targets = {}, {}
    defaults = {}
    for r in add_rows:
        fam = family_of(r["address"])
        iface = r["interface"]
        if not iface:
            if fam not in defaults:
                defaults[fam] = await default_iface(ex, fam)
            iface = defaults[fam]
        if not iface or not IFACE_RE.fullmatch(iface):
            updates[r["id"]] = {"state": "missing"}
            errors.append(f"{r['address']}: cannot determine a valid interface")
            continue
        prefix = r["prefix_len"]
        if prefix is None:
            # shortcut: prefix of the first same-family address on the interface, else host route (/32, /128)
            prefix = next((f["prefix"] for f in found if f["iface"] == iface and f["family"] == fam
                           and not f["dynamic"] and f["scope"] == "global"), None)
            if prefix is None:
                prefix = 128 if fam == "inet6" else 32
        if iface == mgmt:
            ctx.log(f"{iface} carries the management address; only adding {r['address']}, nothing is replaced")
        plan.setdefault(iface, []).append(f"{r['address']}/{prefix}")
        targets[r["id"]] = (iface, prefix, r["address"])
    if plan:
        mgr = await detect_manager(ex)
        ctx.log(f"network manager: {mgr or 'unknown'}")
        start_mutation = getattr(ctx, "start_network_mutation", None)
        if start_mutation:
            start_mutation(plan, mgr)
        persistence_warnings = []

        def persistence_warn(message):
            persistence_warnings.append(message)
            warn(message)

        persisted = await PERSIST[mgr](ex, plan, persistence_warn) if mgr else set()
        if persistence_warnings:
            errors.append("network persistence requires operator recovery")
        if not mgr:
            warn("network manager not detected; addresses are added live only and will NOT survive reboot")
        else:
            for iface in set(plan) - persisted:
                warn(f"addresses on {iface} are live only and will NOT survive reboot")
        for iface, items in plan.items():
            for a in items:
                res = await ex.run(f"ip addr add {shlex.quote(a)} dev {shlex.quote(iface)}", check=False)
                if res.rc and "exists" not in (res.err + res.out).lower():
                    errors.append(f"ip addr add {a} dev {iface} failed: {res.err.strip()[-200:]}")
                else:
                    ctx.log(f"added {a} dev {iface}")
        after = {f["address"]: f for f in await scan(ex)}
        for rid, (iface, prefix, addr) in targets.items():
            f = after.get(norm(addr))
            row = next(r for r in add_rows if r["id"] == rid)
            if f and f["iface"] == iface and f["prefix"] == prefix:
                updates[rid] = {"state": "added", **({"interface": f["iface"]} if not row["interface"] else {}),
                                **({"prefix_len": f["prefix"]} if row["prefix_len"] is None else {})}
            else:
                updates[rid] = {"state": "missing"}
                errors.append(f"{addr} is still absent or has an unexpected interface or prefix after adding")
    if not errors:
        ctx.log("addresses verified: " + ", ".join(f"{r['address']}={updates[r['id']]['state']}" for r in rows))
    checkpoint = getattr(ctx, "update_network_checkpoint", None)
    if plan and not errors and checkpoint and getattr(ctx, "start_network_mutation", None):
        original_checkpoint = checkpoint

        def checkpoint(session, apply):
            from .models import ProvisionJob
            original_checkpoint(session, apply)
            job = session.get(ProvisionJob, ctx.network_mutation_job_id)
            if job is None or job.network_mutation_intent is None:
                raise ProvisionError("network mutation reservation missing")
            complete = getattr(ctx, "complete_network_step", None)
            if complete is None:
                raise ProvisionError("network step completion unavailable")
            complete(session)
            job.network_mutation_intent = None

    _save(sf, updates, checkpoint, expected={row["id"]: row for row in rows})
    for e in errors:
        ctx.log("error: " + e)
    if errors:
        raise ProvisionError("; ".join(errors)[:500])


async def hop_network(ctx):
    """Hop nodes: fill an empty WAN interface / hop IP from the host (the interface carrying the SSH address)."""
    node, sf = ctx.node, ctx.session_factory
    if getattr(node, "kind", None) != "hop" or sf is None or (node.wan_interface and node.hop_ip):
        return "skipped"
    found = await scan(ctx.executor)
    host = norm(node.ssh_host or "")
    here = next((f for f in found if f["address"] == host and f["family"] == "inet"), None)
    iface = node.wan_interface or (here["iface"] if here else await default_iface(ctx.executor, "inet"))
    if not iface or not IFACE_RE.fullmatch(iface):
        raise ProvisionError("cannot determine the hop WAN interface; set it on the node")
    hop_ip = node.hop_ip or (host if here else next((f["address"] for f in found if f["iface"] == iface
                                                      and f["family"] == "inet" and f["scope"] == "global"), None))
    if not hop_ip:
        raise ProvisionError("cannot determine the hop IP; set it on the node")
    from . import service
    from .models import Node
    with sf.begin() as s:
        def apply():
            result = s.execute(update(Node).where(
                Node.id == node.id, Node.kind == node.kind, Node.ssh_host == node.ssh_host,
                Node.wan_interface == node.wan_interface, Node.hop_ip == node.hop_ip,
            ).values(wan_interface=iface, hop_ip=hop_ip))
            if result.rowcount != 1:
                raise ProvisionError("hop network configuration changed during scan; retry")
            service.bump_revision(s, node.id)
        checkpoint = getattr(ctx, "update_network_checkpoint", None)
        if checkpoint:
            checkpoint(s, apply)
        else:
            apply()
    node.wan_interface, node.hop_ip = iface, hop_ip
    ctx.log(f"hop network: {iface} {hop_ip}")


async def scan_node(ex, node, sf):
    """Manual check: no host changes. Updates row state/interface/prefix/mode, returns extras on the primary interface."""
    rows = _rows(sf, node.id)
    found = await scan(ex)
    updates, missing, warnings = reconcile(rows, found)
    for r in missing:
        updates[r["id"]] = {"state": "missing"}
        if r["mode"] == "dynamic":
            warnings.append(f"{r['address']} is dynamic and absent on the node")
    _save(sf, updates, expected={row["id"]: row for row in rows}, reject_active=True, scan_node_snapshot=node)
    known = {norm(r["address"]) for r in rows}
    primary = await default_iface(ex, "inet")
    extra = [dict(address=f["address"], prefix_len=f["prefix"], interface=f["iface"],
                  mode="dynamic" if f["dynamic"] else "static")
             for f in found if f["iface"] == primary and f["scope"] == "global" and f["address"] not in known]
    return dict(warnings=warnings, unregistered=extra, primary_interface=primary)
