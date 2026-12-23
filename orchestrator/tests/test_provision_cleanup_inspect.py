import asyncio
import os
from types import SimpleNamespace

import pytest

from wgoctopus_orch import provision_cleanup_inspect as inspector
from wgoctopus_orch.provision import ProvisionError
from wgoctopus_orch.provision_steps import harden


@pytest.fixture
def trusted_tree(tmp_path, monkeypatch):
    directory = tmp_path / 'home'
    directory.mkdir()
    target = directory / 'authorized_keys'
    target.write_bytes(b'key material\n')
    original = os.fstat

    def trusted(fd):
        info = original(fd)
        values = list(info)
        values[4] = 0
        if info.st_ino == os.stat('/tmp').st_ino and info.st_dev == os.stat('/tmp').st_dev:
            values[0] &= ~0o022
        return os.stat_result(values)

    monkeypatch.setattr(inspector.os, 'fstat', trusted)
    return directory, target


def test_bounded_inspection(trusted_tree):
    _, target = trusted_tree
    target.write_bytes(b'x' * 48000)
    assert inspector.inspect(str(target), max_bytes=48000)['size'] == 48000
    target.write_bytes(b'x' * 48001)
    with pytest.raises(ValueError, match='too large'):
        inspector.inspect(str(target), max_bytes=48000)


def test_inspection_and_unsafe_entries(trusted_tree):
    directory, target = trusted_tree
    assert inspector.inspect(str(target))['size'] == len(b'key material\n')
    target.chmod(0o666)
    with pytest.raises(ValueError):
        inspector.inspect(str(target))
    target.chmod(0o600)
    os.link(target, directory / 'other')
    with pytest.raises(ValueError):
        inspector.inspect(str(target))
    (directory / 'other').unlink()
    target.unlink()
    target.symlink_to('/etc/passwd')
    with pytest.raises(OSError):
        inspector.inspect(str(target))


def test_inspection_rejects_writable_or_symlink_directory(trusted_tree):
    directory, target = trusted_tree
    directory.chmod(0o777)
    with pytest.raises(ValueError):
        inspector.inspect(str(target))
    directory.chmod(0o700)
    link = directory.parent / 'link'
    link.symlink_to(directory, target_is_directory=True)
    with pytest.raises(OSError):
        inspector.inspect(str(link / target.name))


def test_harden_requires_explicit_true_and_never_mutates():
    class Executor:
        bootstrap_user = 'root'
        def __init__(self):
            self.commands = []

        async def run(self, command):
            self.commands.append(command)

    executor = Executor()
    ctx = SimpleNamespace(executor=executor, options={}, log=lambda message: None)
    assert asyncio.run(harden(ctx)) == 'skipped'
    ctx.options = {'harden': False}
    assert asyncio.run(harden(ctx)) == 'skipped'
    assert not executor.commands
    ctx.options = {'harden': True}
    with pytest.raises(ProvisionError, match='safe journaled retirement'):
        asyncio.run(harden(ctx))
    assert len(executor.commands) == 1
    assert executor.commands[0].startswith('python3 -c ')
    assert 'iptables' not in executor.commands[0]
    assert 'PermitRootLogin' not in executor.commands[0]


def test_harden_success_only_retires_bootstrap_key(monkeypatch):
    calls = []
    transport = object()

    async def retire(actual_transport, node_id, *, harden):
        calls.append((actual_transport, node_id, harden))

    monkeypatch.setattr(
        'wgoctopus_orch.provision_cleanup_transaction.retire_bootstrap_key', retire
    )
    ctx = SimpleNamespace(
        options={'harden': True}, cleanup_transport=transport,
        node=SimpleNamespace(id=42), log=lambda message: None,
    )
    asyncio.run(harden(ctx))
    assert calls == [(transport, 42, True)]
