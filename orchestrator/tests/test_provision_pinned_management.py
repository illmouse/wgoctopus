from types import SimpleNamespace

import asyncssh
import pytest

from wgoctopus_orch import provision


@pytest.mark.asyncio
async def test_pinned_management_uses_stored_key_and_approved_host(monkeypatch):
    key = asyncssh.generate_private_key('ssh-ed25519')
    host_key = asyncssh.generate_private_key('ssh-ed25519')
    other = asyncssh.generate_private_key('ssh-ed25519')
    node = SimpleNamespace(ssh_private_key_enc='encrypted',
                           ssh_public_key=key.export_public_key().decode(),
                           ssh_host='example.invalid', ssh_port=22, ssh_user='manager')
    crypto = SimpleNamespace(decrypt=lambda _: key.export_private_key())
    settings = SimpleNamespace(ssh_connect_timeout=5)
    seen = {}

    async def connect(host, **kwargs):
        seen.update(kwargs)
        verifier = kwargs['client_factory']()
        assert verifier.validate_host_public_key(host, host, 22, host_key)
        assert not verifier.validate_host_public_key(host, host, 22, other)
        return object()

    monkeypatch.setattr(asyncssh, 'connect', connect)
    executor = await provision.open_pinned_management_executor(
        node, settings, crypto, host_key.get_fingerprint())
    assert executor.use_sudo
    assert seen['password_auth'] is False
    assert seen['kbdint_auth'] is False
    assert seen['agent_path'] is None
    assert seen['client_keys'][0].get_fingerprint() == key.get_fingerprint()


@pytest.mark.asyncio
async def test_pinned_management_refuses_missing_proof_and_key_mismatch(monkeypatch):
    key = asyncssh.generate_private_key('ssh-ed25519')
    other = asyncssh.generate_private_key('ssh-ed25519')
    node = SimpleNamespace(ssh_private_key_enc='encrypted',
                           ssh_public_key=other.export_public_key().decode(),
                           ssh_host='example.invalid', ssh_port=22, ssh_user='manager')
    crypto = SimpleNamespace(decrypt=lambda _: key.export_private_key())
    settings = SimpleNamespace(ssh_connect_timeout=5)

    async def forbidden(*args, **kwargs):
        pytest.fail('must refuse before connecting')

    monkeypatch.setattr(asyncssh, 'connect', forbidden)
    with pytest.raises(provision.ProvisionError, match='fingerprint'):
        await provision.open_pinned_management_executor(node, settings, crypto, None)
    with pytest.raises(provision.ProvisionError, match='inconsistent'):
        await provision.open_pinned_management_executor(node, settings, crypto, key.get_fingerprint())
