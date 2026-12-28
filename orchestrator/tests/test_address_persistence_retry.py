from types import SimpleNamespace

import pytest
import yaml

from wgoctopus_orch import provision_addresses as mod


@pytest.mark.asyncio
async def test_runtime_only_is_persisted_on_next_run(monkeypatch):
    row = dict(id=1, address='198.51.100.10', prefix_len=32, interface='ens18', mode='static', state='unknown')
    found = []
    plans, commands, logs = [], [], []
    monkeypatch.setattr(mod, '_rows', lambda *_: [row])
    monkeypatch.setattr(mod, '_save', lambda _, updates: row.update(updates[1]))

    async def scan(_):
        return list(found)

    async def detect(_):
        return 'netplan'

    async def persist(_, plan, warn):
        plans.append({k: list(v) for k, v in plan.items()})
        return set() if len(plans) == 1 else {'ens18'}

    class Executor:
        async def run(self, cmd, **kwargs):
            commands.append(cmd)
            if cmd.startswith('ip addr add'):
                found.append(dict(address=row['address'], iface='ens18', prefix=32, family='inet',
                                  dynamic=False, scope='global'))
            return SimpleNamespace(rc=0, out='', err='')

    monkeypatch.setattr(mod, 'scan', scan)
    monkeypatch.setattr(mod, 'detect_manager', detect)
    monkeypatch.setitem(mod.PERSIST, 'netplan', persist)
    ctx = SimpleNamespace(session_factory=object(), node=SimpleNamespace(id=1, ssh_host=''),
                          executor=Executor(), log=logs.append)
    await mod.addresses(ctx)
    await mod.addresses(ctx)
    assert plans == [{'ens18': ['198.51.100.10/32']}] * 2
    assert sum(cmd.startswith('ip addr add') for cmd in commands) == 1
    assert any('NOT survive reboot' in message for message in logs)
    assert row['state'] == 'present'


@pytest.mark.asyncio
async def test_netplan_existing_foreign_address_is_not_duplicated():
    class Executor:
        def __init__(self):
            self.commands = []

        async def run(self, cmd, **kwargs):
            self.commands.append(cmd)
            if 'netplan get --root-dir' in cmd:
                out = yaml.safe_dump({'network': {'ethernets': {'ens18': {'addresses': ['198.51.100.10/32']}}}})
            elif cmd == 'ip -j link show':
                out = '[{"ifname": "ens18"}]'
            else:
                out = ''
            return SimpleNamespace(rc=0, out=out, err='')

    ex = Executor()
    assert await mod._persist_netplan(ex, {'ens18': ['198.51.100.10/32']}, lambda _: None) == {'ens18'}
    assert not any(cmd.startswith('tee ') or cmd == 'netplan apply' for cmd in ex.commands)


@pytest.mark.asyncio
async def test_unrelated_named_match_does_not_block_persistence():
    from test_netplan_persistence import Executor

    ex = Executor({'ens18': {'dhcp4': True}, 'other': {'match': {'name': 'eth*'}}})
    warnings = []
    assert await mod._persist_netplan(ex, {'ens18': ['198.51.100.10/32']}, warnings.append) == {'ens18'}
    assert yaml.safe_load(ex.old)['network']['ethernets']['ens18']['addresses'] == ['198.51.100.10/32']
    assert not warnings


@pytest.mark.asyncio
async def test_networkmanager_does_not_duplicate_existing_address():
    class Executor:
        def __init__(self):
            self.commands = []

        async def run(self, cmd, **kwargs):
            self.commands.append(cmd)
            out = 'wired' if 'GENERAL.CONNECTION' in cmd else (
                '198.51.100.10/32' if 'ipv4.addresses connection show' in cmd else '')
            return SimpleNamespace(rc=0, out=out, err='')

    ex = Executor()
    assert await mod._persist_nm(ex, {'ens18': ['198.51.100.10/32']}, lambda _: None) == {'ens18'}
    assert not any('connection modify' in cmd for cmd in ex.commands)


@pytest.mark.asyncio
@pytest.mark.parametrize('actual_iface,actual_prefix', [('ens19', 32), ('ens18', 24)])
async def test_failed_add_retry_never_persists_wrong_observation(monkeypatch, actual_iface, actual_prefix):
    from wgoctopus_orch.provision import ProvisionError

    row = dict(id=1, address='198.51.100.10', prefix_len=None, interface=None, mode='static', state='unknown')
    wrong = dict(address=row['address'], iface=actual_iface, prefix=actual_prefix, family='inet',
                 dynamic=False, scope='global')
    scans = iter([[], [wrong], [wrong], [wrong]])
    plans = []
    monkeypatch.setattr(mod, '_rows', lambda *_: [row.copy()])
    monkeypatch.setattr(mod, '_save', lambda _, updates: row.update(updates[1]))

    async def scan(_):
        return next(scans)

    async def default(*_):
        return 'ens18'

    async def detect(_):
        return 'netplan'

    async def persist(_, plan, warn):
        plans.append({k: list(v) for k, v in plan.items()})
        return set(plan)

    class Executor:
        async def run(self, cmd, **kwargs):
            return SimpleNamespace(rc=1, out='', err='already exists')

    monkeypatch.setattr(mod, 'scan', scan)
    monkeypatch.setattr(mod, 'default_iface', default)
    monkeypatch.setattr(mod, 'detect_manager', detect)
    monkeypatch.setitem(mod.PERSIST, 'netplan', persist)
    ctx = SimpleNamespace(session_factory=object(), node=SimpleNamespace(id=1, ssh_host=''),
                          executor=Executor(), log=lambda _: None)
    for _ in range(2):
        with pytest.raises(ProvisionError, match='ip addr add'):
            await mod.addresses(ctx)
        assert (row['state'], row['interface'], row['prefix_len']) == ('missing', 'ens18', 32)
    assert plans == [{'ens18': ['198.51.100.10/32']}] * 2
