# ruff: noqa: C408
"""Provisioning step 'addresses': verify node IPs on the host and add missing static ones.

Only ever ADDS addresses. Existing addresses, DHCP configuration and files not owned by wgoctopus are never
modified or removed. Persistence goes to a wgoctopus-owned file/drop-in per network manager; when no safe
persistent route exists the address is added live (`ip addr add`) with a warning that it won't survive reboot.
"""
import fnmatch
import ipaddress
import json
import re
import shlex

import yaml
from sqlalchemy import select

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
        if row["mode"] == "static" and (
            (row["interface"] and row["interface"] != f["iface"])
            or (row["prefix_len"] is not None and row["prefix_len"] != f["prefix"])
        ):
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
    # Ask netplan to merge foreign files with its own precedence rules.
    cmd = '''tmp=$(mktemp -d) || exit 1; trap 'rm -rf "$tmp"' EXIT;
for dir in lib etc run; do if [ -d /$dir/netplan ]; then
mkdir -p "$tmp/$dir/netplan" || exit 1;
cp -a /$dir/netplan/. "$tmp/$dir/netplan/" || exit 1; fi; done;
rm -f "$tmp/etc/netplan/90-wgoctopus-addresses.yaml";
netplan get --root-dir "$tmp"'''
    config = await ex.run(cmd, check=False)
    links = await ex.run("ip -j link show", check=False)
    try:
        if config.rc or links.rc:
            raise ValueError("cannot read netplan configuration or interfaces")
        ethernets = (yaml.safe_load(config.out) or {}).get("network", {}).get("ethernets", {}) or {}
        names = [link["ifname"] for link in json.loads(links.out)]
        if not isinstance(ethernets, dict):
            raise TypeError("invalid ethernet definitions")
    except (ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError) as exc:
        warn(f"cannot safely resolve netplan interfaces: {exc}")
        return set()
    old = await _read(ex, NETPLAN_FILE)
    if old:
        try:
            previous = yaml.safe_load(old)["network"]["ethernets"]
            if not isinstance(previous, dict):
                raise ValueError("invalid ethernet definitions")
            for net_id, definition in previous.items():
                foreign = ethernets.get(net_id)
                match = foreign.get("match") if isinstance(foreign, dict) else None
                iface = match.get("name") if isinstance(match, dict) else net_id
                if (not isinstance(net_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", net_id)
                        or not isinstance(definition, dict) or set(definition) != {"addresses"}
                        or not isinstance(definition["addresses"], list)
                        or any(not isinstance(a, str) for a in definition["addresses"])
                        or not isinstance(foreign, dict) or not isinstance(iface, str) or iface not in names
                        or (match is not None and (not isinstance(match, dict) or set(match) != {"name"}
                                                   or any(c in iface for c in "*?[") or foreign.get("set-name")))):
                    raise ValueError(f"unsafe existing definition {net_id}")
                for other_id, other in ethernets.items():
                    if other_id == net_id:
                        continue
                    other_match = other.get("match") if isinstance(other, dict) else None
                    if (other_match is None and other_id == iface) or (isinstance(other_match, dict)
                            and isinstance(other_match.get("name"), str)
                            and fnmatch.fnmatchcase(iface, other_match["name"])):
                        raise ValueError(f"ambiguous existing definition {net_id}")
            if old != render_netplan({key: value["addresses"] for key, value in previous.items()}):
                raise ValueError("file is not in the managed format")
        except (ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError) as exc:
            warn(f"cannot safely update {NETPLAN_FILE}: {exc}; file left unchanged")
            return set()
    ok, by_id = {}, {}
    for iface, adds in plan.items():
        candidates, unsafe = [], False
        for net_id, definition in ethernets.items():
            if not isinstance(net_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", net_id):
                unsafe = True
                continue
            if not isinstance(definition, dict):
                unsafe = True
                continue
            match = definition.get("match")
            if match is None:
                matches = net_id == iface
            elif isinstance(match, dict) and isinstance(match.get("name"), str):
                matches = fnmatch.fnmatchcase(iface, match["name"])
                if matches and (match["name"] != iface or set(match) != {"name"} or definition.get("set-name")
                                or any(n != iface and fnmatch.fnmatchcase(n, match["name"]) for n in names)):
                    unsafe = True
            else:
                unsafe = True
                continue
            if matches:
                candidates.append(net_id)
        if unsafe or len(candidates) != 1:
            warn(f"{iface}: netplan definition missing or ambiguous; not writing netplan config")
            continue
        configured = ethernets[candidates[0]].get("addresses", []) or []
        if not isinstance(configured, list):
            warn(f"{iface}: invalid netplan addresses; not writing netplan config")
            continue
        ok[iface] = adds
        existing = {a for a in configured if isinstance(a, str)}
        needed = set(adds) - existing
        if needed:
            by_id.setdefault(candidates[0], set()).update(needed)
    if not ok:
        return set()
    if not by_id:
        return set(ok)
    old = await _read(ex, NETPLAN_FILE)
    merged = by_id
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
        existing = {}
        for key in ("ipv4", "ipv6"):
            res = await ex.run(f"nmcli -e no -g {key}.addresses connection show {shlex.quote(con)}", check=False)
            if res.rc:
                warn(f"cannot read NetworkManager {key} addresses for {iface}; not writing config")
                break
            existing[key] = set(res.out.replace(",", " " ).split())
        else:
            for a in set(adds):
                key = "ipv6" if ":" in a else "ipv4"
                if a not in existing[key]:
                    await ex.run(f"nmcli connection modify {shlex.quote(con)} +{key}.addresses {shlex.quote(a)}")
            if (await ex.run(f"nmcli device reapply {shlex.quote(iface)}", check=False)).rc != 0:
                warn(f"nmcli device reapply {iface} failed; connection updated but may not be active")
            done.add(iface)
    return done


PERSIST = {"netplan": _persist_netplan, "networkd": _persist_networkd,
           "ifupdown": _persist_ifupdown, "networkmanager": _persist_nm}


def _rows(ctx_or_sf, node_id):
    with ctx_or_sf() as s:
        return [dict(id=a.id, address=a.address, prefix_len=a.prefix_len, interface=a.interface, mode=a.mode,
                     state=a.state) for a in s.scalars(
            select(NodeAddress).where(NodeAddress.node_id == node_id).order_by(NodeAddress.id))]


def _save(sf, updates):
    with sf.begin() as s:
        for rid, ch in updates.items():
            row = s.get(NodeAddress, rid)
            for k, v in ch.items():
                setattr(row, k, v)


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
    # Runtime presence does not establish persistence.
    by_addr = {f["address"]: f for f in found}
    for r in rows:
        f = by_addr.get(norm(r["address"]))
        if (r not in missing and r["mode"] == "static" and f and not f["dynamic"]
                and IFACE_RE.fullmatch(f["iface"]) and f["prefix"] is not None):
            plan.setdefault(f["iface"], []).append(f"{r['address']}/{f['prefix']}")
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
        persisted = await PERSIST[mgr](ex, plan, warn) if mgr else set()
        if not mgr:
            warn("network manager not detected; addresses are added live only and will NOT survive reboot")
        else:
            for iface in set(plan) - persisted:
                warn(f"addresses on {iface} are live only and will NOT survive reboot")
        add_failures = {}
        runtime_plan = {(iface, f"{addr}/{prefix}") for iface, prefix, addr in targets.values()}
        for iface, items in plan.items():
            for a in items:
                if (iface, a) not in runtime_plan:
                    continue
                res = await ex.run(f"ip addr add {shlex.quote(a)} dev {shlex.quote(iface)}", check=False)
                if res.rc:
                    add_failures[(iface, a)] = res.err.strip()
                else:
                    ctx.log(f"added {a} dev {iface}")
        after = {f["address"]: f for f in await scan(ex)}
        for rid, (iface, prefix, addr) in targets.items():
            f = after.get(norm(addr))
            row = next(r for r in add_rows if r["id"] == rid)
            failure = add_failures.get((iface, f"{addr}/{prefix}"))
            if not (f and f["iface"] == iface and f["prefix"] == prefix):
                errors.append(f"ip addr add {addr}/{prefix} dev {iface} verification failed: "
                              f"{failure or 'unexpected interface, prefix or absent address'}")
                updates[rid] = {"state": "missing", "interface": iface, "prefix_len": prefix}
            elif f:
                updates[rid] = {"state": "added", **({"interface": f["iface"]} if not row["interface"] else {}),
                                **({"prefix_len": f["prefix"]} if row["prefix_len"] is None else {})}
            else:
                updates[rid] = {"state": "missing"}
                errors.append(f"{addr} is still absent after adding")
    _save(sf, updates)
    for e in errors:
        ctx.log("error: " + e)
    if errors:
        raise ProvisionError("; ".join(errors))
    ctx.log("addresses verified: " + ", ".join(f"{r['address']}={updates[r['id']]['state']}" for r in rows))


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
        row = s.get(Node, node.id)
        row.wan_interface, row.hop_ip = iface, hop_ip
        service.bump_revision(s, node.id)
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
    _save(sf, updates)
    known = {norm(r["address"]) for r in rows}
    primary = await default_iface(ex, "inet")
    extra = [dict(address=f["address"], prefix_len=f["prefix"], interface=f["iface"],
                  mode="dynamic" if f["dynamic"] else "static")
             for f in found if f["iface"] == primary and f["scope"] == "global" and f["address"] not in known]
    return dict(warnings=warnings, unregistered=extra, primary_interface=primary)
