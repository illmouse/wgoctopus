import asyncio
from types import SimpleNamespace

import asyncssh
import pytest

from wgoctopus_orch import provision


def test_management_keyonly_loopback(monkeypatch, tmp_path, approved_ssh_node):
    async def scenario():
        expected = asyncssh.generate_private_key('ssh-ed25519')
        wrong = asyncssh.generate_private_key('ssh-ed25519')
        host_key = asyncssh.generate_private_key('ssh-ed25519')
        attempts = []
        commands = []
        options = []
        real_connect = asyncssh.connect

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                attempts.append(('login', username))
                return True

            def public_key_auth_supported(self):
                return True

            def validate_public_key(self, username, key):
                attempts.append(('key', key.get_fingerprint()))
                return key.get_fingerprint() == expected.get_fingerprint()

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                attempts.append(('password', username))
                return True

        def capture(*args, **kwargs):
            options.append(kwargs)
            return real_connect(*args, **kwargs)

        async def process_handler(process):
            commands.append(process.command)
            process.exit(0)

        listener = await asyncssh.listen('127.0.0.1', 0, server_factory=Server,
                                         server_host_keys=[host_key], process_factory=process_handler)
        ssh_dir = tmp_path / '.ssh'
        ssh_dir.mkdir()
        wrong_path = ssh_dir / 'wrong'
        wrong.write_private_key(str(wrong_path))
        (ssh_dir / 'config').write_text(f'Host *\n  IdentityFile {wrong_path}\n')
        monkeypatch.setenv('HOME', str(tmp_path))
        monkeypatch.setattr(asyncssh, 'connect', capture)
        node = SimpleNamespace(ssh_host='127.0.0.1', ssh_port=listener.get_port(),
                               ssh_user='management', ssh_private_key_enc=expected.export_private_key())
        factory, node = approved_ssh_node(node, host_key)
        identity = provision.ssh_identity.load_approved_identity(factory, node)
        executor = provision.SshExecutor(None, crypto=SimpleNamespace(decrypt=lambda value: value), session_factory=factory, identity=identity)
        settings = SimpleNamespace(ssh_connect_timeout=5)
        try:
            await executor.verify_management(node, settings)
            assert commands == ['sudo -n true']
            assert attempts[0] == ('login', 'management')
            assert set(attempts[1:]) == {('key', expected.get_fingerprint())}
            assert options[0]["config"] is None
            assert options[0]["client_certs"] == []
            assert options[0]["agent_path"] is None
            assert options[0]["pkcs11_provider"] is None
            for name in ("password_auth", "kbdint_auth", "host_based_auth", "gss_auth"):
                assert options[0][name] is False
            assert options[0]["public_key_auth"] is True
            assert options[0]["preferred_auth"] == "publickey"
            assert options[0]["disable_trivial_auth"] is True
            assert len(options[0]['client_keys']) == 1
            assert options[0]['client_keys'][0].get_fingerprint() == expected.get_fingerprint()
            attempts.clear()
            node.ssh_private_key_enc = wrong.export_private_key()
            with pytest.raises(asyncssh.PermissionDenied):
                await executor.verify_management(node, settings)
            assert attempts == [('login', 'management'), ('key', wrong.get_fingerprint())]
            assert len(options) == 2
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())


def test_management_rejects_none_auth(monkeypatch, approved_ssh_node):
    async def scenario():
        key = asyncssh.generate_private_key('ssh-ed25519')
        host_key = asyncssh.generate_private_key('ssh-ed25519')

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return False

        listener = await asyncssh.listen('127.0.0.1', 0, server_factory=Server,
                                         server_host_keys=[host_key])
        node = SimpleNamespace(ssh_host='127.0.0.1', ssh_port=listener.get_port(),
                               ssh_user='management', ssh_private_key_enc=key.export_private_key())
        factory, node = approved_ssh_node(node, host_key)
        identity = provision.ssh_identity.load_approved_identity(factory, node)
        executor = provision.SshExecutor(None, crypto=SimpleNamespace(decrypt=lambda value: value), session_factory=factory, identity=identity)
        try:
            with pytest.raises(asyncssh.PermissionDenied):
                await executor.verify_management(node, SimpleNamespace(ssh_connect_timeout=5))
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())


@pytest.mark.asyncio
@pytest.mark.parametrize('status', [1, None, 'cancelled'])
async def test_management_closes_connection_on_command_failure(monkeypatch, status, approved_ssh_node):
    from unittest.mock import AsyncMock, Mock

    key = asyncssh.generate_private_key('ssh-ed25519')
    conn = SimpleNamespace(close=Mock(), wait_closed=AsyncMock(), run=AsyncMock())
    if status == 'cancelled':
        conn.run.side_effect = asyncio.CancelledError()
    else:
        conn.run.return_value = SimpleNamespace(exit_status=status)
    monkeypatch.setattr(asyncssh, 'connect', AsyncMock(return_value=conn))
    node = SimpleNamespace(ssh_host='127.0.0.1', ssh_port=22, ssh_user='manager',
                           ssh_private_key_enc=key.export_private_key())
    host_key = asyncssh.generate_private_key('ssh-ed25519')
    factory, node = approved_ssh_node(node, host_key)
    identity = provision.ssh_identity.load_approved_identity(factory, node)
    executor = provision.SshExecutor(None, crypto=SimpleNamespace(decrypt=lambda value: value), session_factory=factory, identity=identity)
    with pytest.raises(asyncio.CancelledError if status == 'cancelled' else provision.ProvisionError):
        await executor.verify_management(node, SimpleNamespace(ssh_connect_timeout=5))
    conn.close.assert_called_once_with()
    conn.wait_closed.assert_awaited_once_with()
