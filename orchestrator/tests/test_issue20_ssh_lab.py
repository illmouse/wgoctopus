import os
from types import SimpleNamespace

import asyncssh
import pytest

from wgoctopus_orch.provision import ProvisionError, SshExecutor
from wgoctopus_orch.provision_legacy_recovery import reconcile


@pytest.mark.asyncio
async def test_ssh_missing_token_fails_closed():
    port = os.environ.get('ISSUE20_LAB_PORT')
    if not port:
        pytest.skip('isolated SSH lab is opt-in')
    key_dir = os.environ['ISSUE20_LAB_KEY_DIR']
    async with asyncssh.connect(
        '127.0.0.1', port=int(port), username='root',
        client_keys=[key_dir + '/client_key'], known_hosts=key_dir + '/known_hosts',
        config=None, agent_path=None,
    ) as conn:
        executor = SshExecutor(conn)
        assert (await executor.run('test ! -e /etc/wgoctopus/token', check=False)).rc == 0
        with pytest.raises(ProvisionError, match='cannot verify agent token'):
            await reconcile(SimpleNamespace(executor=executor, token='expected'), 'agent token', 'failed')
        assert (await executor.run('test ! -e /etc/wgoctopus/token', check=False)).rc == 0


@pytest.mark.asyncio
async def test_ssh_token_matching_and_conflict(monkeypatch):
    port = os.environ.get('ISSUE20_LAB_PORT')
    if not port:
        pytest.skip('isolated SSH lab is opt-in')
    key_dir = os.environ['ISSUE20_LAB_KEY_DIR']
    async with asyncssh.connect(
        '127.0.0.1', port=int(port), username='root',
        client_keys=[key_dir + '/client_key'], known_hosts=key_dir + '/known_hosts',
        config=None, agent_path=None,
    ) as conn:
        executor = SshExecutor(conn)
        created = await executor.run('mktemp -d /tmp/wgoctopus-issue20-test.XXXXXXXX')
        directory = created.out.strip()
        assert directory.startswith('/tmp/wgoctopus-issue20-test.')
        import shlex

        from wgoctopus_orch import provision_legacy_recovery

        path = shlex.quote(directory)
        monkeypatch.setattr(provision_legacy_recovery, 'AGENT_DIR', directory)
        ctx = SimpleNamespace(executor=executor, token='expected', log=lambda message: None)
        try:
            await executor.run(f'printf retained > {path}/bootstrap')
            await executor.run(f'echo wrong > {path}/token')
            with pytest.raises(ProvisionError, match='conflicting agent token'):
                await reconcile(ctx, 'agent token', 'failed')
            assert (await executor.run(f'cat {path}/token')).out == 'wrong\n'
            await executor.run(f'echo expected > {path}/token')
            assert await reconcile(ctx, 'agent token', 'ok') == 'skipped'
            assert (await executor.run(f'cat {path}/bootstrap')).out == 'retained'
        finally:
            await executor.run(f'rm -f {path}/token {path}/bootstrap && rmdir {path}')
