"""Run a published placement review through pinned SSH to a real agent."""
import asyncio
import base64
import os
import signal
import socket
import subprocess
import sys
from pathlib import Path

import asyncssh
from cryptography.fernet import Fernet

import issue16_ssh_driver as lab
from wgoctopus_orch import node_identity, reviewed_apply, service
from wgoctopus_orch.config import Settings
from wgoctopus_orch.crypto import Crypto
from wgoctopus_orch.db import consumer_scope, make_engine, make_session_factory, upgrade_to_head
from wgoctopus_orch.revision_history import current_state
from wgoctopus_orch.transport import SshTunnelTransport


async def exercise(agent_port, token, directory):
    for args in (('addr', 'add', '192.0.2.10/32', 'dev', 'lo'),
                 ('addr', 'add', '192.0.2.30/32', 'dev', 'lo'),
                 ('link', 'add', 'uplink0', 'type', 'dummy'),
                 ('link', 'set', 'uplink0', 'up'),
                 ('addr', 'add', '198.51.100.1/24', 'dev', 'uplink0')):
        subprocess.run(('ip', *args), check=True)
    host_key = asyncssh.generate_private_key('ssh-ed25519')
    client_key = asyncssh.generate_private_key('ssh-ed25519')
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
    known_hosts.write_text(f'[127.0.0.1]:{port} {host_key.export_public_key().decode().strip()}\n')
    crypto = Crypto(Fernet.generate_key())
    url = f'sqlite:///{directory}/acceptance.db'
    upgrade_to_head(url)
    engine = make_engine(url)
    with consumer_scope(make_session_factory(engine)) as sessions:
        transport = SshTunnelTransport(Settings(ssh_known_hosts=str(known_hosts), ssh_tofu=False),
                                       crypto=crypto, session_factory=sessions)
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(('192.0.2.30', 0))
        receiver.setblocking(False)
        try:
            with make_session_factory(engine)() as session:
                node = service.create_node(session, 'lab', '127.0.0.1', 'lab', ssh_port=port,
                    agent_port=agent_port, agent_token=token,
                    ssh_private_key=client_key.export_private_key().decode(),
                    addresses=['192.0.2.10'], crypto=crypto)
                session.flush()
                node_identity.record_observation(session, node.id, node.ssh_host, node.ssh_port,
                                                 host_key.export_public_key(), 0)
                node_identity.confirm(session, node.id, 1, host_key.get_fingerprint(), 'lab')
                session.commit()
                instance = service.create_instance(session, 'wgotest0', 12345, '10.10.0.1/24',
                    mtu=1400, egress_interface='uplink0', crypto=crypto)
                peer = service.add_peer(session, instance.id, 'packet-peer', owner=service.PROBE_OWNER, crypto=crypto)
                service.place(session, instance.id, node.id, crypto=crypto)
                service.set_placement_bind(session, instance.id, node.id, '192.0.2.10', crypto)
                desired = current_state(session, node.id, crypto)
                assert desired['interfaces'][0]['bind_ip'] == '192.0.2.10'
                store = reviewed_apply.ReviewStore()
                ticket = await reviewed_apply.preview(session, node.id, 'lab', transport, crypto, store)
                plan = ticket['plan']
                print(f"review plan ID: {plan['plan_id']}", flush=True)
                assert any(op.get('daemon', {}).get('bind_ip') == '192.0.2.10' for op in plan['operations'])
                result = await reviewed_apply.execute(session, node.id, 'lab', ticket['review_token'],
                    ticket['plan_digest'], lambda node: transport, crypto, store)
                assert result == {'status': 'applied', 'revision': desired['revision']}
                try:
                    await reviewed_apply.execute(session, node.id, 'lab', ticket['review_token'],
                        ticket['plan_digest'], lambda node: transport, crypto, store)
                    raise AssertionError('review replay accepted')
                except reviewed_apply.ReviewRefused:
                    pass
                async with transport.open(node) as connection:
                    response = await connection.request('POST', '/v1/reviewed-execute',
                        json={'plan_id': plan['plan_id']}, timeout=30)
                    assert response.status_code == 409, (response.status_code, response.text)
                print(f'exact plan {plan["plan_id"]} applied; both replays refused', flush=True)
                # Set only the lab peer endpoint to trigger a packet from the reviewed daemon.
                peer_hex = base64.b64decode(peer.public_key).hex()
                reader, writer = await asyncio.open_unix_connection('/run/amneziawg/wgotest0.sock')
                writer.write(f'set=1\npublic_key={peer_hex}\nendpoint=192.0.2.30:{receiver.getsockname()[1]}\npersistent_keepalive_interval=1\n\n'.encode())
                await writer.drain()
                reply = await reader.readuntil(b'\n\n')
                writer.close()
                await writer.wait_closed()
                assert b'errno=0' in reply, reply
                packet, source = await asyncio.wait_for(asyncio.get_running_loop().sock_recvfrom(receiver, 65535), 10)
                assert source[0] == '192.0.2.10', source
                print(f'packet source={source[0]} bytes={len(packet)} PASS', flush=True)
        finally:
            # The lab agent is terminated by its driver, so stop its daemon children first.
            children = Path(f'/proc/{os.getpid()}/task/{os.getpid()}/children').read_text().split()
            for child in children:
                for child_list in Path(f'/proc/{child}/task').glob('*/children'):
                    for daemon_pid in child_list.read_text().split():
                        executable = Path(f'/proc/{daemon_pid}/exe')
                        if executable.exists() and os.path.samefile(executable, sys.argv[2]):
                            os.kill(int(daemon_pid), signal.SIGTERM)
            receiver.close()
            await transport.close()
            engine.dispose()
        server.close()
        await server.wait_closed()


if __name__ == '__main__':
    lab.exercise = exercise
    lab.__file__ = __file__
    raise SystemExit(lab.main())
