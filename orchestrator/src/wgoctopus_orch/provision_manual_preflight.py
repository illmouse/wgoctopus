"""Explicit, read-only inspection of a manual management handoff."""
import asyncio
import json
import shlex
from pathlib import Path
from types import SimpleNamespace

from .models import Node, ProvisionHandoff
from .provision import ProvisionError, open_pinned_management_executor
from .provision_steps import restricted_authorized_keys

_LOADER = r'''import json,os,sys,types
try:
 data=sys.stdin.buffer.read(200001)
 if len(data)>200000: raise ValueError()
 request=json.loads(data)
 if set(request)!={'sources','name','key'}: raise ValueError()
 package=types.ModuleType('bundle'); package.__path__=[]; sys.modules['bundle']=package
 for name in ('provision_journal','provision_account_verify'):
  module=types.ModuleType('bundle.'+name); module.__package__='bundle'
  sys.modules[module.__name__]=module
  exec(compile(request['sources'][name],name,'exec'),module.__dict__)
 if os.geteuid()!=0: raise ValueError()
 try:
  module.verify_account(request['name'],request['key'].encode())
 except ValueError as exc:
  errors={'account identity not found':'account_missing','account identity mismatch':'account_mismatch','authorized keys missing':'key_missing','authorized keys mismatch':'key_mismatch'}
  code=errors.get(str(exc))
  if code: print(json.dumps({'error':code},separators=(',',':')))
  sys.exit(1)
 print('{"verified":true}')
except Exception:
 sys.exit(1)
'''


def _snapshot(session, node_id):
    node = session.get(Node, node_id)
    handoff = session.get(ProvisionHandoff, node_id)
    if (node is None or handoff is None or handoff.status != 'manual_action'
            or not handoff.original_host or not handoff.original_port
            or (node.ssh_host, node.ssh_port) != (handoff.original_host, handoff.original_port)
            or not node.ssh_user or node.ssh_user == 'root' or not node.agent_port):
        raise ProvisionError('manual handoff endpoint or identity proof missing or changed')
    return (tuple(getattr(node, field) for field in (
        'ssh_host', 'ssh_port', 'ssh_user', 'ssh_private_key_enc', 'ssh_public_key', 'agent_port')),
        tuple(getattr(handoff, field) for field in (
            'status', 'original_host', 'original_port', 'bootstrap_user',
            'bootstrap_public_key', 'bootstrap_auth_method', 'harden_opt_in')))


async def manual_action_preflight(session_factory, crypto, settings, node_id, approved_host_fingerprint):
    """Inspect the handoff without changing its state or authorizing a retry."""
    with session_factory() as session:
        snapshot = _snapshot(session, node_id)
    node = SimpleNamespace(**dict(zip(('ssh_host', 'ssh_port', 'ssh_user',
        'ssh_private_key_enc', 'ssh_public_key', 'agent_port'), snapshot[0])))
    if not node.ssh_public_key:
        raise ProvisionError('stored management SSH identity is required')
    executor = await open_pinned_management_executor(node, settings, crypto, approved_host_fingerprint)
    try:
        return await verify_manual_handoff(session_factory, node_id, executor, snapshot)
    finally:
        await executor.close()


async def verify_manual_handoff(session_factory, node_id, executor, snapshot):
    """Verify using a caller-owned pinned executor and its pre-connection snapshot."""
    with session_factory() as session:
        if _snapshot(session, node_id) != snapshot:
            raise ProvisionError('manual handoff changed during verification')
    node = SimpleNamespace(**dict(zip(('ssh_host', 'ssh_port', 'ssh_user',
        'ssh_private_key_enc', 'ssh_public_key', 'agent_port'), snapshot[0])))
    if not node.ssh_public_key:
        raise ProvisionError('stored management SSH identity is required')
    sources = {name: Path(__file__).with_name(name + '.py').read_text(encoding='utf-8')
               for name in ('provision_journal', 'provision_account_verify')}
    data = json.dumps({'sources': sources, 'name': node.ssh_user,
        'key': restricted_authorized_keys(node.ssh_public_key, node.agent_port)}).encode()
    if len(data) > 200000:
        raise ProvisionError('preflight request too large')
    process = None
    try:
        async def exchange():
            nonlocal process
            command = 'sudo -n python3 -I -S -c ' + shlex.quote(_LOADER)
            process = await executor.conn.create_process(command, encoding=None, window=8193, max_pktsize=8193)
            async def write():
                process.stdin.write(data)
                await process.stdin.drain()
                process.stdin.write_eof()
            async def read(stream):
                result = bytearray()
                while True:
                    chunk = await stream.read(min(4096, 8193 - len(result)))
                    if not chunk:
                        return bytes(result)
                    result.extend(chunk)
                    if len(result) > 8192:
                        raise ValueError('response too large')
            async with asyncio.TaskGroup() as group:
                group.create_task(write())
                out = group.create_task(read(process.stdout))
                err = group.create_task(read(process.stderr))
                group.create_task(process.wait_closed())
            response = out.result().strip()
            if process.exit_status == 1 and not err.result():
                diagnostics = {
                    b'{"error":"account_missing"}': 'account identity not found',
                    b'{"error":"account_mismatch"}': 'account identity mismatch',
                    b'{"error":"key_missing"}': 'authorized keys missing',
                    b'{"error":"key_mismatch"}': 'authorized keys mismatch',
                }
                if response in diagnostics:
                    raise ProvisionError('manual handoff verification refused: ' + diagnostics[response])
            if process.exit_status != 0 or err.result() or response != b'{"verified":true}':
                raise ValueError('sudo or verifier failed')
        try:
            await asyncio.wait_for(exchange(), 30)
        except ProvisionError:
            raise
        except Exception as exc:
            raise ProvisionError('manual handoff verification refused: sudo or verifier failed') from exc
        with session_factory() as session:
            if _snapshot(session, node_id) != snapshot:
                raise ProvisionError('manual handoff changed during verification')
        return {'verified': True, 'status': 'manual_action'}
    finally:
        if process is not None:
            process.close()
