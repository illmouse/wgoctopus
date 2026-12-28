import json
from types import SimpleNamespace

import pytest
import yaml

from wgoctopus_orch.provision_addresses import _persist_netplan, render_netplan


class Executor:
    def __init__(self, definitions, names=('ens18',)):
        self.config = yaml.safe_dump({'network': {'version': 2, 'ethernets': definitions}})
        self.names = names
        self.old = ''
        self.commands = []

    async def run(self, cmd, **kwargs):
        self.commands.append(cmd)
        if 'netplan get --root-dir' in cmd:
            out = self.config
        elif cmd == 'ip -j link show':
            out = json.dumps([{'ifname': name} for name in self.names])
        elif cmd.startswith('cat '):
            out = self.old
        elif cmd.startswith('tee '):
            self.old = kwargs['stdin'].decode()
            out = ''
        else:
            out = ''
        return SimpleNamespace(rc=0, out=out, err='')


@pytest.mark.asyncio
@pytest.mark.parametrize('net_id,definition', [
    ('ens18', {'dhcp4': True}),
    ('named', {'match': {'name': 'ens18'}, 'dhcp4': True}),
])
async def test_resolves_and_repeats(net_id, definition):
    ex = Executor({net_id: definition})
    warnings = []
    plan = {'ens18': ['192.0.2.10/32']}
    assert await _persist_netplan(ex, plan, warnings.append) == {'ens18'}
    first = ex.old
    assert await _persist_netplan(ex, plan, warnings.append) == {'ens18'}
    assert ex.old == first
    assert yaml.safe_load(ex.old)['network']['ethernets'] == {net_id: {'addresses': ['192.0.2.10/32']}}
    assert yaml.safe_load(ex.config)['network']['ethernets'][net_id] == definition
    assert not warnings


@pytest.mark.asyncio
@pytest.mark.parametrize('definitions,names', [
    ({'ens18': {'dhcp4': True}, 'all-en': {'match': {'name': 'en*'}}}, ('ens18',)),
    ({'all-en': {'match': {'name': 'en*'}}}, ('ens18', 'ens19')),
    ({'all-en': {'match': {'name': 'en*'}}}, ('ens18',)),
])
async def test_ambiguous_never_writes(definitions, names):
    ex = Executor(definitions, names)
    warnings = []
    assert await _persist_netplan(ex, {'ens18': ['192.0.2.10/32']}, warnings.append) == set()
    assert warnings and 'ambiguous' in warnings[0]
    assert not ex.old
    assert not any(cmd.startswith('tee ') or cmd == 'netplan apply' for cmd in ex.commands)


@pytest.mark.asyncio
@pytest.mark.parametrize('actual_iface,actual_prefix,success', [
    ('ens18', 32, True),
    ('ens19', 32, False),
    ('ens18', 24, False),
    (None, None, False),
])
@pytest.mark.parametrize('return_code', [0, 2])
async def test_addresses_verifies_failed_add_after_netplan(monkeypatch, actual_iface, actual_prefix, success, return_code):
    from wgoctopus_orch import provision_addresses as mod
    from wgoctopus_orch.provision import ProvisionError

    row = dict(id=1, address='198.18.21.103', prefix_len=32, interface='ens18', mode='static', state='unknown')
    management = dict(address='192.168.2.36', iface='ens18', prefix=24, family='inet', dynamic=True, scope='global')
    target = dict(address=row['address'], iface=actual_iface, prefix=actual_prefix, family='inet', dynamic=False, scope='global')
    scans = iter([[management], [management] + ([target] if actual_iface else [])])
    saved = {}
    monkeypatch.setattr(mod, '_rows', lambda *_: [row])
    monkeypatch.setattr(mod, '_save', lambda _, updates: saved.update(updates))

    async def scan(_):
        return next(scans)

    async def detect(_):
        return 'netplan'

    async def persist(*_):
        return {'ens18'}

    monkeypatch.setattr(mod, 'scan', scan)
    monkeypatch.setattr(mod, 'detect_manager', detect)
    monkeypatch.setitem(mod.PERSIST, 'netplan', persist)

    class AddFailure:
        async def run(self, cmd, **kwargs):
            return SimpleNamespace(rc=return_code, out='', err='Error: ipv4: Address already assigned.' if return_code else '')

    ctx = SimpleNamespace(session_factory=object(), node=SimpleNamespace(id=1, ssh_host='192.168.2.36'),
                          executor=AddFailure(), log=lambda _: None)
    if success:
        await mod.addresses(ctx)
        assert saved[1]['state'] == 'added'
    else:
        with pytest.raises(ProvisionError, match='ip addr add'):
            await mod.addresses(ctx)
        assert saved[1]['state'] == 'missing'
        assert saved[1]['interface'] == 'ens18'
        assert saved[1]['prefix_len'] == 32


@pytest.mark.asyncio
async def test_legacy_broad_glob_is_not_rewritten_or_applied():
    ex = Executor({'ens18': {'dhcp4': True}, 'legacy': {'match': {'name': 'en*'}}})
    ex.old = render_netplan({'legacy': ['192.0.2.1/32']})
    original = ex.old
    warnings = []
    assert await _persist_netplan(ex, {'ens18': ['192.0.2.10/32']}, warnings.append) == set()
    assert ex.old == original
    assert any('unsafe' in w and 'unchanged' in w for w in warnings)
    assert not any(cmd.startswith('tee ') or cmd == 'netplan apply' for cmd in ex.commands)


@pytest.mark.asyncio
async def test_custom_owned_file_is_preserved():
    ex = Executor({'ens18': {'dhcp4': True}})
    ex.old = render_netplan({'ens18': ['192.0.2.1/32']}) + '      mtu: 1400\n'
    original = ex.old
    warnings = []
    assert await _persist_netplan(ex, {'ens18': ['192.0.2.10/32']}, warnings.append) == set()
    assert ex.old == original
    assert any('unchanged' in w for w in warnings)
    assert not any(cmd.startswith('tee ') or cmd == 'netplan apply' for cmd in ex.commands)
