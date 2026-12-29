"""Run the real lab agent over a strictly pinned loopback-only SSH tunnel.

Usage: PYTHONPATH=orchestrator/src python issue16_ssh_driver.py LAB_AGENT AWG_DAEMON
Both arguments must be absolute paths. Requires unprivileged namespaces and ip/mount.
"""
import asyncio
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import asyncssh
from cryptography.fernet import Fernet

from wgoctopus_orch import node_identity, ssh_identity
from wgoctopus_orch.agent_client import AgentClient
from wgoctopus_orch.db import consumer_scope, make_engine, make_session_factory
from wgoctopus_orch.models import Base, Node
from wgoctopus_orch.config import Settings
from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.transport import SshTunnelTransport


async def exercise(agent_port, token, directory):
    host_key = asyncssh.generate_private_key('ssh-ed25519')
    client_key = asyncssh.generate_private_key('ssh-ed25519')
    wrong_key = asyncssh.generate_private_key('ssh-ed25519')
    public = client_key.convert_to_public()

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == 'lab' and key == public

        def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
            return dest_host == '127.0.0.1' and dest_port == agent_port

    server = await asyncssh.create_server(Server, '127.0.0.1', 0, server_host_keys=[host_key])
    port = server.get_port()
    known_hosts = Path(directory) / 'known_hosts'
    crypto = Crypto(Fernet.generate_key())
    node = SimpleNamespace(id=1, ssh_host='127.0.0.1', ssh_port=port, ssh_user='lab',
                           agent_port=agent_port, mgmt_mode='push',
                           ssh_private_key_enc=crypto.encrypt(client_key.export_private_key().decode()),
                           agent_token_enc=crypto.encrypt(token))
    settings = Settings(ssh_known_hosts=str(known_hosts), ssh_tofu=False)

    engine = make_engine(f'sqlite:///{directory}/ssh-lab.db')
    Base.metadata.create_all(engine)
    with consumer_scope(make_session_factory(engine)) as sessions:
        with sessions.begin() as session:
            session.add(Node(id=1, name='lab', ssh_host=node.ssh_host, ssh_port=port,
                             ssh_user='lab', agent_port=agent_port, mgmt_mode='push',
                             ssh_private_key_enc=node.ssh_private_key_enc, agent_token_enc=node.agent_token_enc))

        def pin(key):
            with sessions.begin() as session:
                current = session.get(Node, 1)
                from wgoctopus_orch.models import NodeIdentity
                identity = session.get(NodeIdentity, 1)
                revision = identity.revision if identity else 0
                node_identity.record_observation(session, 1, current.ssh_host, port, key.export_public_key(), revision)
                node_identity.confirm(session, 1, revision + 1, key.get_fingerprint(), 'lab')

        try:
            pin(wrong_key)
            transport = SshTunnelTransport(settings, crypto=crypto, session_factory=sessions)
            try:
                try:
                    async with transport.open(node):
                        raise AssertionError('mismatched host key accepted')
                except ssh_identity.IdentityFailure as exc:
                    assert exc.code == 'identity_mismatch'
                    print('mismatched host key rejected: PASS', flush=True)
            finally:
                await transport.close()

            pin(host_key)
            transport = SshTunnelTransport(settings, crypto=crypto, session_factory=sessions)
            try:
                async with transport.open(node) as session:
                    receipt = session.verified_identity_receipt()
                    assert receipt and receipt.host_key_fingerprint == host_key.get_fingerprint()
                    client = AgentClient(session)
                    health = await client.healthz()
                    revision, checksum, state = await client.get_state()
                    assert health and revision == 1 and state['revision'] == 1 and checksum
                    print(f'healthz: {health.strip()} PASS; state revision={revision} PASS; pinned receipt PASS', flush=True)
            finally:
                await transport.close()
        finally:
            server.close()
            await server.wait_closed()
            engine.dispose()


def main():
    if len(sys.argv) != 3 or not all(Path(p).is_absolute() and Path(p).is_file() for p in sys.argv[1:]):
        raise SystemExit(__doc__)
    if os.environ.get('WGOCTOPUS_LAB_SSH_CHILD') != '1':
        env = os.environ.copy()
        for kind in ('user', 'net', 'mnt'):
            env[f'WGOCTOPUS_HOST_{kind.upper()}NS'] = os.readlink(f'/proc/self/ns/{kind}')
        env['WGOCTOPUS_LAB_SSH_CHILD'] = '1'
        return subprocess.run(['unshare', '-Urnm', sys.executable, __file__, *sys.argv[1:]], env=env, check=False).returncode

    for kind in ('user', 'net', 'mnt'):
        host = os.environ.get(f'WGOCTOPUS_HOST_{kind.upper()}NS')
        if not host or host == os.readlink(f'/proc/self/ns/{kind}'):
            raise RuntimeError(f'{kind} namespace is not isolated')
    mapping = Path('/proc/self/uid_map').read_text().split()
    if len(mapping) != 3 or mapping[0] != '0' or mapping[2] != '1':
        raise RuntimeError('unsafe uid mapping')
    subprocess.run(['mount', '--make-rprivate', '/'], check=True)
    subprocess.run(['mount', '-t', 'tmpfs', 'tmpfs', '/run'], check=True)
    Path('/run/amneziawg').mkdir(mode=0o700)
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    with tempfile.TemporaryDirectory(prefix='issue16-ssh-lab-') as directory:
        token = secrets.token_urlsafe(32)
        env = dict(os.environ, WGOCTOPUS_TEST_REAL_DAEMON=sys.argv[2],
                   WGOCTOPUS_LAB_DIR=directory, WGOCTOPUS_LAB_TOKEN=token)
        agent = subprocess.Popen([sys.argv[1]], stdout=subprocess.PIPE, text=True, env=env)
        try:
            address = agent.stdout.readline().strip()
            host, port = address.rsplit(':', 1)
            if host != '127.0.0.1' or not 0 < int(port) < 65536:
                raise RuntimeError(f'invalid lab agent endpoint: {address!r}')
            asyncio.run(exercise(int(port), token, directory))
        finally:
            agent.terminate()
            try:
                agent.wait(timeout=5)
            except subprocess.TimeoutExpired:
                agent.kill()
                agent.wait()
            agent.stdout.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
