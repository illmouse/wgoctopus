# ruff: noqa: C408, RUF059
"""'addresses' provisioning step against a stateful fake host."""
import json
from types import SimpleNamespace

import pytest
from sqlalchemy import select
from test_provision_steps import factory_for

from wgoctopus_orch.config import Settings
from wgoctopus_orch.models import NodeAddress
from wgoctopus_orch.provision import ExecResult, ProvisionError, StepContext
from wgoctopus_orch.provision_addresses import (
    addresses,
    parse_oneline,
    render_ifupdown,
    render_netplan,
    scan_node,
)
from wgoctopus_orch.service import add_node_address, create_node


class NetHost:
    use_sudo = False

    def __init__(self, manager="netplan", have_json=True, dynamic=(), iface_defined=True):
        self.manager, self.have_json, self.dynamic = manager, have_json, set(dynamic)
        self.iface_defined = iface_defined
        self.addrs = [("eth0", "198.51.100.10", 24)]
        self.cmds, self.files = [], {}

    def _links(self):
        out = {}
        for ifn, a, p in self.addrs:
            info = dict(family="inet6" if ":" in a else "inet", local=a, prefixlen=p, scope="global")
            if a in self.dynamic:
                info.update(dynamic=True, valid_life_time=3000)
            else:
                info["valid_life_time"] = 4294967295
            out.setdefault(ifn, []).append(info)
        return [dict(ifname=i, addr_info=v) for i, v in out.items()]

    async def run(self, cmd, *, stdin=None, stdin_path=None, timeout=120, check=True):
        self.cmds.append(cmd)
        rc, out, err = 0, "", ""
        if cmd == "ip -j addr show":
            rc, out = (0, json.dumps(self._links())) if self.have_json else (1, "")
        elif cmd == "ip -o addr show":
            out = "".join(
                f"2: {i}    {'inet6' if ':' in a else 'inet'} {a}/{p} scope global{' dynamic' if a in self.dynamic else ''} {i}\\"
                f"       valid_lft {'3000sec' if a in self.dynamic else 'forever'} preferred_lft forever\n"
                for i, a, p in self.addrs)
        elif cmd.startswith(("ip -j route get", "ip -j -6 route get")):
            out = json.dumps([{"dst": "1.1.1.1", "dev": "eth0"}])
        elif cmd.startswith("test -d /etc/netplan"):
            rc = 0 if self.manager == "netplan" else 1
        elif cmd.startswith("systemctl is-active"):
            rc = 0 if self.manager == "networkd" else 1
        elif cmd.startswith("test -f /etc/network/interfaces"):
            rc = 0 if self.manager == "ifupdown" else 1
        elif cmd.startswith("command -v nmcli"):
            rc = 0 if self.manager == "networkmanager" else 1
        elif cmd.startswith("grep -lsE"):
            rc = 0 if self.iface_defined else 1
        elif cmd.startswith("grep -qE"):
            rc = 0
        elif "Name=" in cmd and cmd.startswith("grep -lE"):
            out = "/etc/systemd/network/10-eth0.network\n"
        elif cmd.startswith("nmcli -g"):
            out = "Wired connection 1\n"
        elif cmd.startswith("tee "):
            self.files[cmd.split()[1]] = stdin.decode()
        elif cmd.startswith("cat "):
            out = self.files.get(cmd.split()[1], "")
        elif cmd.startswith("ip addr add "):
            a, p = cmd.split()[3].strip("'").split("/")
            ifn = cmd.split()[5].strip("'")
            if any(x[1] == a for x in self.addrs):
                rc, err = 2, "RTNETLINK answers: File exists"
            else:
                self.addrs.append((ifn, a, int(p)))
        if check and rc:
            raise ProvisionError(f"command failed (rc={rc})")
        return ExecResult(rc, out, err)

    async def close(self):
        pass


def setup(session, crypto, host, *rows):
    setup.n = getattr(setup, "n", 0) + 1
    node = create_node(session, f"n{setup.n}", "198.51.100.10", "root", crypto=crypto)
    for r in rows:
        add_node_address(session, node.id, r)
    sf = factory_for(session)
    ctx = StepContext(SimpleNamespace(id=node.id, ssh_host="198.51.100.10"), Settings(), host, {}, session_factory=sf)
    return ctx, sf, node.id


def rows(sf, nid):
    with sf() as s:
        return {a.address: a for a in s.scalars(select(NodeAddress).where(NodeAddress.node_id == nid))}


NETPLAN_EXPECTED = (
    "# Managed by wgoctopus. Only adds addresses; edits are overwritten.\n"
    "network:\n  version: 2\n  ethernets:\n    eth0:\n      addresses:\n"
    '      - "203.0.113.5/24"\n')


@pytest.mark.asyncio
async def test_all_present_no_changes(session, crypto):
    host = NetHost()
    ctx, sf, nid = setup(session, crypto, host, {"address": "198.51.100.10"})
    await addresses(ctx)
    r = rows(sf, nid)["198.51.100.10"]
    assert (r.state, r.interface, r.prefix_len, r.mode) == ("present", "eth0", 24, "static")
    assert host.files == {} and not any(c.startswith(("ip addr add", "tee", "netplan")) for c in host.cmds)


@pytest.mark.asyncio
async def test_missing_static_netplan(session, crypto):
    host = NetHost("netplan")
    ctx, sf, nid = setup(session, crypto, host, {"address": "203.0.113.5"})
    await addresses(ctx)
    assert host.files["/etc/netplan/90-wgoctopus-addresses.yaml"] == NETPLAN_EXPECTED
    cmds = host.cmds
    assert "chmod 600 /etc/netplan/90-wgoctopus-addresses.yaml" in cmds
    assert cmds.index("netplan generate") < cmds.index("netplan apply") < cmds.index("ip addr add 203.0.113.5/24 dev eth0")
    assert not any("netplan try" in c for c in cmds)
    r = rows(sf, nid)["203.0.113.5"]
    assert (r.state, r.interface, r.prefix_len) == ("added", "eth0", 24)


@pytest.mark.asyncio
async def test_dynamic_present_warns_without_changes(session, crypto):
    host = NetHost(dynamic={"198.51.100.10"})
    ctx, sf, nid = setup(session, crypto, host, {"address": "198.51.100.10", "mode": "static"})
    await addresses(ctx)
    r = rows(sf, nid)["198.51.100.10"]
    assert (r.state, r.mode) == ("present", "dynamic")
    assert "DHCP" in "\n".join(ctx._lines) and "will not be managed" in "\n".join(ctx._lines)
    assert not any(c.startswith(("ip addr add", "tee")) for c in host.cmds)


@pytest.mark.asyncio
async def test_dynamic_missing_is_not_added(session, crypto):
    host = NetHost()
    ctx, sf, nid = setup(session, crypto, host, {"address": "203.0.113.9", "mode": "dynamic"})
    await addresses(ctx)
    assert rows(sf, nid)["203.0.113.9"].state == "missing"
    assert not any(c.startswith("ip addr add") for c in host.cmds)


@pytest.mark.asyncio
async def test_unknown_manager_live_add_with_warning(session, crypto):
    host = NetHost(manager=None, have_json=False)  # also exercises the `ip -o addr` fallback
    ctx, sf, nid = setup(session, crypto, host, {"address": "203.0.113.5", "prefix_len": 28, "interface": "eth0"})
    await addresses(ctx)
    assert host.files == {}
    assert "ip addr add 203.0.113.5/28 dev eth0" in host.cmds
    assert "NOT survive reboot" in "\n".join(ctx._lines)
    assert rows(sf, nid)["203.0.113.5"].state == "added"


@pytest.mark.asyncio
async def test_netplan_iface_not_defined_stays_live_only(session, crypto):
    host = NetHost("netplan", iface_defined=False)
    ctx, sf, nid = setup(session, crypto, host, {"address": "203.0.113.5"})
    await addresses(ctx)
    assert host.files == {} and "netplan apply" not in host.cmds
    assert "NOT survive reboot" in "\n".join(ctx._lines)


@pytest.mark.asyncio
async def test_no_addresses_skipped(session, crypto):
    host = NetHost()
    ctx, _, _ = setup(session, crypto, host)
    assert await addresses(ctx) == "skipped"
    assert host.cmds == []


@pytest.mark.asyncio
async def test_networkd_ifupdown_nm_commands(session, crypto):
    host = NetHost("networkd")
    ctx, sf, nid = setup(session, crypto, host, {"address": "203.0.113.5"})
    await addresses(ctx)
    assert host.files["/etc/systemd/network/10-eth0.network.d/90-wgoctopus.conf"].endswith("[Network]\nAddress=203.0.113.5/24\n")
    assert "networkctl reload" in host.cmds
    host = NetHost("ifupdown")
    ctx, sf, nid = setup(session, crypto, host, {"address": "203.0.113.5"})
    await addresses(ctx)
    assert host.files["/etc/network/interfaces.d/wgoctopus-addresses"] == render_ifupdown({"eth0": ["203.0.113.5/24"]})
    assert "up ip addr add 203.0.113.5/24 dev eth0 || true" in host.files["/etc/network/interfaces.d/wgoctopus-addresses"]
    host = NetHost("networkmanager")
    ctx, sf, nid = setup(session, crypto, host, {"address": "203.0.113.5"})
    await addresses(ctx)
    assert "nmcli connection modify 'Wired connection 1' +ipv4.addresses 203.0.113.5/24" in host.cmds
    assert "nmcli device reapply eth0" in host.cmds


def test_renderers_and_fallback_parser():
    assert render_netplan({"eth0": ["203.0.113.5/24"]}) == NETPLAN_EXPECTED
    line = "2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global dynamic eth0\\       valid_lft 86400sec preferred_lft 86400sec"
    [f] = parse_oneline(line)
    assert (f["iface"], f["address"], f["prefix"], f["dynamic"]) == ("eth0", "10.0.0.5", 24, True)


@pytest.mark.asyncio
async def test_scan_reports_unregistered_without_changes(session, crypto):
    host = NetHost()
    host.addrs.append(("eth0", "198.51.100.77", 24))
    ctx, sf, nid = setup(session, crypto, host, {"address": "198.51.100.10"}, {"address": "203.0.113.5"})
    rep = await scan_node(host, SimpleNamespace(id=nid), sf)
    assert [u["address"] for u in rep["unregistered"]] == ["198.51.100.77"]
    r = rows(sf, nid)
    assert r["198.51.100.10"].state == "present" and r["203.0.113.5"].state == "missing"
    assert not any(c.startswith(("ip addr add", "tee")) for c in host.cmds)


def test_api_scan_endpoint(api_client):
    client, *_ = api_client
    host = NetHost()
    host.addrs.append(("eth0", "198.51.100.77", 24))

    async def opener(node, settings):
        return host

    client.app.state.provision.executor_factory = opener
    nid = client.post("/v1/nodes", json={"name": "s1", "ssh_host": "198.51.100.10", "ssh_user": "root",
                                         "agent_token": "tok-0123456789abcdef"}).json()["id"]
    client.post(f"/v1/nodes/{nid}/addresses", json={"address": "198.51.100.10"})
    client.post(f"/v1/nodes/{nid}/addresses", json={"address": "203.0.113.5"})
    r = client.post(f"/v1/nodes/{nid}/addresses/scan")
    assert r.status_code == 200, r.text
    body = r.json()
    assert [u["address"] for u in body["unregistered"]] == ["198.51.100.77"]
    assert {a["address"]: a["state"] for a in body["addresses"]} == {"198.51.100.10": "present", "203.0.113.5": "missing"}
    assert client.post("/v1/nodes/999/addresses/scan").status_code == 404


@pytest.mark.asyncio
async def test_hop_network_discovers_wan_interface_and_hop_ip(session, crypto):
    import json
    from types import SimpleNamespace

    from wgoctopus_orch.models import Node
    from wgoctopus_orch.provision_addresses import hop_network
    from wgoctopus_orch.service import create_node

    node = create_node(session, "hop-auto", "-", "root", crypto=crypto, kind="hop", mgmt_mode="pull")
    session.commit()
    ip = json.dumps([{"ifname": "ens3", "addr_info": [{"local": "198.51.100.7", "prefixlen": 24, "family": "inet"}]}])

    class Ex:
        async def run(self, cmd, **_):
            return SimpleNamespace(rc=0, out=ip, err="")

    ns = SimpleNamespace(id=node.id, kind="hop", ssh_host="198.51.100.7", wan_interface=None, hop_ip=None)
    from sqlalchemy.orm import sessionmaker

    from wgoctopus_orch.crypto import set_default_crypto
    ctx = SimpleNamespace(node=ns, session_factory=sessionmaker(session.get_bind()), executor=Ex(), log=lambda m: None)
    set_default_crypto(crypto)
    try:
        await hop_network(ctx)
    finally:
        set_default_crypto(None)
    session.expire_all()
    row = session.get(Node, node.id)
    assert (row.wan_interface, row.hop_ip) == ("ens3", "198.51.100.7")
    assert await hop_network(ctx) == "skipped"
