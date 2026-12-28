from types import SimpleNamespace
from unittest.mock import AsyncMock

import asyncssh
import pytest

from wgoctopus_orch import key_rotation, ssh_identity
from wgoctopus_orch.models import Node, NodeIdentity


@pytest.mark.asyncio
@pytest.mark.parametrize('change_approval', [False, True])
async def test_rotation_rechecks_approval_before_swap(
        approved_ssh_node, crypto, monkeypatch, change_approval):
    host_key = asyncssh.generate_private_key('ssh-ed25519')
    old_key = asyncssh.generate_private_key('ssh-ed25519')
    node = SimpleNamespace(ssh_host='127.0.0.1', ssh_port=22, ssh_user='manager',
                           ssh_private_key_enc=crypto.encrypt(old_key.export_private_key().decode()))
    factory, node = approved_ssh_node(node, host_key)
    identity = ssh_identity.load_approved_identity(factory, node)
    from conftest import LockConnection
    executor = SimpleNamespace(identity=identity, run=AsyncMock(), close=AsyncMock(),
                               conn=LockConnection(), use_sudo=True)
    monkeypatch.setattr(key_rotation, 'open_executor', AsyncMock(return_value=executor))

    async def verify(snapshot, settings, private, session_factory, approved):
        assert approved == identity
        if change_approval:
            with factory.begin() as db:
                db.get(NodeIdentity, node.id).revision += 1

    monkeypatch.setattr(key_rotation, '_verify_new_key', verify)
    settings = SimpleNamespace(ssh_connect_timeout=5)
    if change_approval:
        with pytest.raises(key_rotation.KeyRotationError, match='identity_changed'):
            await key_rotation.rotate_node_ssh_key(node.id, settings, crypto, factory)
    else:
        result = await key_rotation.rotate_node_ssh_key(node.id, settings, crypto, factory)
        assert result['status'] == 'rotated'
        assert result['old_key_removed']
    with factory() as db:
        stored = db.get(Node, node.id)
        current_key = asyncssh.import_private_key(crypto.decrypt(stored.ssh_private_key_enc))
        assert (current_key.get_fingerprint() == old_key.get_fingerprint()) == change_approval
    assert executor.run.await_count == (1 if change_approval else 2)
    executor.close.assert_awaited_once()
