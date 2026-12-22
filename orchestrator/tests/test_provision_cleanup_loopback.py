import asyncio
import os
import sys
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import pytest
from sqlalchemy.orm import sessionmaker
from test_provision_handoff import approve_fixture

from wgoctopus_orch import provision_cleanup_remote as remote
from wgoctopus_orch.models import Node, ProvisionHandoff
from wgoctopus_orch.provision_cleanup_intent import (
    FreshManagementProof,
    load_cleanup_recovery,
    record_cleanup_intent,
)


@pytest.mark.asyncio
async def test_loopback_bundled_engine_reconciles_retry(session, crypto):
    with tempfile.TemporaryDirectory(dir=Path.home()) as directory:
        root = Path(directory)
        target = root / 'authorized_keys'
        bootstrap = asyncssh.generate_private_key('ssh-ed25519')
        management = asyncssh.generate_private_key('ssh-ed25519')
        preimage = bootstrap.export_public_key() + management.export_public_key()
        target.write_bytes(preimage)
        target.chmod(0o600)
        context = {'account': {'name': 'root', 'uid': 0, 'gid': 0, 'home': '/root'},
                   'management_user': 'manager', 'policy': {'usedns': 'no',
                   'authorizedkeyscommand': 'none', 'authorizedkeysfile': ['.ssh/authorized_keys']}}
        factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
        with factory.begin() as s:
            node = Node(name='loopback', ssh_host='127.0.0.1', ssh_port=22, ssh_user='manager',
                        mgmt_mode='push', agent_token_enc=crypto.encrypt('token'),
                        ssh_public_key=management.export_public_key().decode(),
                        ssh_private_key_enc=crypto.encrypt(management.export_private_key().decode()))
            s.add(node)
            s.flush()
            node_id = node.id
            approval = approve_fixture(s, node)
            s.add(ProvisionHandoff(node_id=node_id, bootstrap_user='root',
                  bootstrap_public_key=bootstrap.export_public_key().decode(),
                  bootstrap_auth_method='publickey', status='pending', original_host='127.0.0.1',
                  original_port=22, harden_opt_in=True))
        loader = remote._CAPTURE_LOADER.replace(
            "with core._target('/root/.ssh/authorized_keys')",
            f'with core._target({str(target)!r})')
        marker = "request=envelope['request']"
        fixture = (
            "original_fstat=os.fstat\n"
            " def test_fstat(fd):\n"
            "  info=original_fstat(fd)\n"
            "  if info.st_uid==os.getuid():\n"
            "   values=list(info); values[4]=0; values[5]=0\n"
            f"   if os.readlink('/proc/self/fd/'+str(fd)) in {[str(p) for p in Path.home().parents]!r}: values[0] &= ~0o022\n"
            "   return os.stat_result(values)\n"
            "  return info\n"
            " os.fstat=test_fstat\n"
            f" module._resolve=lambda context,connection: ({str(target)!r},{str(root / 'state')!r})\n"
            " binding=sys.modules['cleanup_bundle.provision_cleanup_binding']\n"
            " def test_bind(*args, **kwargs):\n"
            f"  data=open({str(target)!r},'rb').read(); info=os.stat({str(target)!r})\n"
            f"  context={context!r}.copy()\n"
            "  context['connection']={'client':'127.0.0.1','client_port':1234,'server':'127.0.0.1','server_port':22}\n"
            "  context['inspection']={'path':'/root/.ssh/authorized_keys','device':info.st_dev,'inode':info.st_ino,'size':len(data),'sha256':hashlib.sha256(data).hexdigest()}\n"
            "  digest=hashlib.sha256(json.dumps(context,sort_keys=True,separators=(',',':')).encode()).hexdigest()\n"
            "  return {'path':'/root/.ssh/authorized_keys','context':context,'digest':digest}\n"
            " binding.bind=test_bind\n " + marker)
        loader = loader.replace(marker, fixture, 1)

        async def handler(process):
            data = await process.stdin.read()
            child = await asyncio.create_subprocess_exec(
                sys.executable, '-I', '-S', '-c', loader, stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                env=dict(os.environ, SSH_CONNECTION='127.0.0.1 1234 127.0.0.1 22'))
            stdout, stderr = await child.communicate(data)
            process.stdout.write(stdout)
            process.stderr.write(stderr)
            process.exit(child.returncode)

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return False

        server = await asyncssh.create_server(
            Server, '127.0.0.1', 0, server_host_keys=[asyncssh.generate_private_key('ssh-ed25519')],
            process_factory=handler, encoding=None)
        try:
            async with asyncssh.connect('127.0.0.1', port=server.get_port(),
                                        username='test', known_hosts=None) as conn:
                client = remote.SshCleanupClient(SimpleNamespace(conn=conn, use_sudo=False))
                read = await client.read_preimage('manager')
                assert read.preimage == preimage
                intent = str(uuid.uuid4())
                proof = FreshManagementProof(node_id, '127.0.0.1', 22, 'manager', management.get_fingerprint(), approval)
                record_cleanup_intent(factory, crypto, node_id, intent, read.preimage, proof, context=context)
                plan = load_cleanup_recovery(factory, crypto, node_id, intent)
                assert await client.status(plan) == 'unprepared'
                assert await client.prepare(plan) == 'prepared'
                assert await client.status(plan) == 'preimage'
                assert await client.apply(plan) == 'applied'
                assert await client.status(plan) == 'postimage'
                inode = target.stat().st_ino
                assert await client.apply(plan) == 'already_applied'
                assert target.stat().st_ino == inode
                assert target.read_bytes() == plan.postimage
                target.write_bytes(b'drift')
                with pytest.raises(ValueError, match='refused'):
                    await client.status(plan)
        finally:
            server.close()
            await server.wait_closed()
