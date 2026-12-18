import asyncio
from types import SimpleNamespace

import asyncssh
import pytest

from wgoctopus_orch import node_identity, provision
from wgoctopus_orch.models import Node, NodeIdentity


def approve(factory, host, port, key, crypto=None):
    public = node_identity.public_key(key.export_public_key())
    with factory.begin() as session:
        node = Node(name='bootstrap', ssh_host=host, ssh_port=port, ssh_user='bootstrap',
                    mgmt_mode='push', agent_token_enc=crypto.encrypt('token') if crypto else 'token',
                    ssh_password_enc=crypto.encrypt('password') if crypto else None)
        session.add(node)
        session.flush()
        session.add(NodeIdentity(node_id=node.id, revision=1, trusted_host=host, trusted_port=port,
                                 trusted_key=public, observed_host=host, observed_port=port, observed_key=public))
    return node


def test_options_validation():
    assert provision.validate_options({}) == {}
    assert provision.validate_options({'bootstrap_auth_policy': 'keyonly'})
    with pytest.raises(provision.ProvisionError):
        provision.validate_options({'bootstrap_auth_policy': 'other'})


def test_real_keyonly_connection(monkeypatch, session):
    from sqlalchemy.orm import sessionmaker

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    async def scenario():
        expected = asyncssh.generate_private_key('ssh-ed25519')
        host_key = asyncssh.generate_private_key('ssh-ed25519')
        offered = []

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                offered.append(('login', username))
                return True

            def public_key_auth_supported(self):
                return True

            def validate_public_key(self, username, key):
                offered.append(('key', key.get_fingerprint()))
                return key.get_fingerprint() == expected.get_fingerprint()

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                offered.append(('password', username))
                return True

        listener = await asyncssh.listen('127.0.0.1', 0, server_factory=Server,
                                         server_host_keys=[host_key])
        node = approve(factory, '127.0.0.1', listener.get_port(), host_key)
        node.ssh_password_enc = 'encrypted'
        settings = SimpleNamespace(ssh_connect_timeout=5)
        crypto = SimpleNamespace(decrypt=lambda _: 'password')
        class Client(asyncssh.SSHClient):
            def validate_host_public_key(self, host, addr, port, key):
                return key.get_fingerprint() == host_key.get_fingerprint()

        monkeypatch.setattr(provision, 'host_key_client', lambda *_: Client)
        monkeypatch.setattr(provision.ssh_keys, 'resolve_client_key',
                            lambda *_: SimpleNamespace(key=expected))
        try:
            executor = await provision.open_executor(node, settings, crypto, factory, bootstrap_auth_policy='keyonly')
            assert executor.bootstrap_auth_method == 'publickey'
            assert asyncssh.import_public_key(executor.bootstrap_public_key).get_fingerprint() == expected.get_fingerprint()
            await executor.close()
            assert offered[0] == ('login', 'bootstrap')
            assert offered[1:] and set(offered[1:]) == {('key', expected.get_fingerprint())}
            offered.clear()
            wrong = asyncssh.generate_private_key('ssh-ed25519')
            monkeypatch.setattr(provision.ssh_keys, 'resolve_client_key',
                                lambda *_: SimpleNamespace(key=wrong))
            with pytest.raises(asyncssh.PermissionDenied):
                await provision.open_executor(node, settings, crypto, factory, bootstrap_auth_policy='keyonly')
            assert offered == [('login', 'bootstrap'), ('key', wrong.get_fingerprint())]
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())


def test_no_resolved_key_never_connects(monkeypatch, session):
    from sqlalchemy.orm import sessionmaker

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    node = approve(factory, '127.0.0.1', 22, asyncssh.generate_private_key('ssh-ed25519'))
    node.ssh_password_enc = 'password'
    monkeypatch.setattr(provision.ssh_keys, 'resolve_client_key', lambda *_: None)
    with pytest.raises(provision.ProvisionError, match='resolved private key'):
        asyncio.run(provision.open_executor(node, None, object(), factory, bootstrap_auth_policy='keyonly'))


def test_keyonly_rejects_no_auth_server(monkeypatch, session, crypto):
    from sqlalchemy.orm import sessionmaker

    from wgoctopus_orch.models import ProvisionCandidate, ProvisionHandoff, ProvisionJob

    async def scenario():
        host_key = asyncssh.generate_private_key('ssh-ed25519')
        key = asyncssh.generate_private_key('ssh-ed25519')
        attempts = []

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                attempts.append(username)
                return False

        class Client(asyncssh.SSHClient):
            def validate_host_public_key(self, host, addr, port, key):
                return key.get_fingerprint() == host_key.get_fingerprint()

        listener = await asyncssh.listen('127.0.0.1', 0, server_factory=Server,
                                         server_host_keys=[host_key])
        factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
        node = approve(factory, '127.0.0.1', listener.get_port(), host_key, crypto)
        node_id = node.id
        monkeypatch.setattr(provision, 'host_key_client', lambda *_: Client)
        monkeypatch.setattr(provision.ssh_keys, 'resolve_client_key',
                            lambda *_: SimpleNamespace(key=key))
        settings = SimpleNamespace(ssh_connect_timeout=5)
        runner = provision.ProvisionRunner(factory, crypto, settings, steps=[])
        try:
            job = runner.create_job(node_id, {'bootstrap_auth_policy': 'keyonly'})
            await runner.run_job(job)
            assert attempts == ['bootstrap']
            with factory() as s:
                assert s.get(ProvisionJob, job).state == 'failed'
                assert s.get(ProvisionCandidate, node_id) is None
                assert s.get(ProvisionHandoff, node_id) is None
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())


def test_keyonly_ignores_hostile_ssh_config(monkeypatch, tmp_path, session):
    from sqlalchemy.orm import sessionmaker

    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    async def scenario():
        expected = asyncssh.generate_private_key('ssh-ed25519')
        wrong = asyncssh.generate_private_key('ssh-ed25519')
        host_key = asyncssh.generate_private_key('ssh-ed25519')
        ssh_dir = tmp_path / '.ssh'
        ssh_dir.mkdir()
        wrong_path = ssh_dir / 'wrong'
        cert_path = ssh_dir / 'wrong-cert.pub'
        agent_path = ssh_dir / 'agent.sock'
        wrong.write_private_key(str(wrong_path))
        (ssh_dir / 'config').write_text(
            f'Host *\n  IdentityFile {wrong_path}\n'
            f'  CertificateFile {cert_path}\n  IdentityAgent {agent_path}\n'
        )
        monkeypatch.setenv('HOME', str(tmp_path))
        offered = []
        options = []
        real_connect = asyncssh.connect

        def capture_connect(*args, **kwargs):
            options.append(kwargs)
            return real_connect(*args, **kwargs)

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def public_key_auth_supported(self):
                return True

            def validate_public_key(self, username, key):
                offered.append(key.get_fingerprint())
                return key.get_fingerprint() == expected.get_fingerprint()

        class Client(asyncssh.SSHClient):
            def validate_host_public_key(self, host, addr, port, key):
                return key.get_fingerprint() == host_key.get_fingerprint()

        listener = await asyncssh.listen('127.0.0.1', 0, server_factory=Server,
                                         server_host_keys=[host_key])
        node = approve(factory, '127.0.0.1', listener.get_port(), host_key)
        monkeypatch.setattr(provision, 'host_key_client', lambda *_: Client)
        monkeypatch.setattr(provision.ssh_keys, 'resolve_client_key',
                            lambda *_: SimpleNamespace(key=expected))
        monkeypatch.setattr(asyncssh, 'connect', capture_connect)
        try:
            executor = await provision.open_executor(
                node, SimpleNamespace(ssh_connect_timeout=5), object(), factory,
                bootstrap_auth_policy='keyonly')
            await executor.close()
            assert options[0]['config'] is None
            assert options[0]['client_certs'] == []
            assert options[0]['agent_path'] is None
            assert offered and set(offered) == {expected.get_fingerprint()}
        finally:
            listener.close()
            await listener.wait_closed()

    asyncio.run(scenario())
