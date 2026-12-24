"""Bounded SSH inspection and guarded bootstrap key retirement."""
import asyncio
import base64
import hashlib
import json
import shlex
from dataclasses import dataclass, field
from pathlib import Path

MAX_REQUEST = 128000
MAX_RESPONSE = 8192
# 48,000 bytes encode to 64,000 base64 bytes, plus bounded metadata.
MAX_PREIMAGE_RESPONSE = 72000
MAX_PREIMAGE = 48000
_MODULES = ('provision_cleanup_inspect', 'provision_cleanup_binding')

# The code and request share stdin; no remote files or dependencies are installed.
_LOADER = r'''import base64,hashlib,json,sys,types
def fail():
 print('{"error":"inspection refused"}')
 sys.exit(1)
try:
 raw=sys.stdin.buffer.read(128001)
 if len(raw)>128000: fail()
 envelope=json.loads(raw)
 if set(envelope)!={'sources','digest','request'}: fail()
 payload=base64.b64decode(envelope['sources'],validate=True)
 if hashlib.sha256(payload).hexdigest()!=envelope['digest']: fail()
 sources=json.loads(payload)
 if set(sources)!={'provision_cleanup_inspect','provision_cleanup_binding'}: fail()
 package=types.ModuleType('cleanup_bundle'); package.__path__=[]
 sys.modules['cleanup_bundle']=package
 for name in ('provision_cleanup_inspect','provision_cleanup_binding'):
  module=types.ModuleType('cleanup_bundle.'+name)
  module.__package__='cleanup_bundle'
  sys.modules[module.__name__]=module
  exec(compile(sources[name],name,'exec'),module.__dict__)
 request=envelope['request']
 if set(request)!={'operation','management_user','server_address','server_port'} or request['operation']!='inspect': fail()
 result=module.bind('root',request['management_user'],request['server_address'],request['server_port'])
 output=json.dumps(result,separators=(',',':'))
 if len(output.encode())>8192: fail()
 print(output)
except Exception:
 fail()
'''


def build_request(management_user, server_address, server_port):
    sources = {name: Path(__file__).with_name(name + '.py').read_text(encoding='utf-8')
               for name in _MODULES}
    payload = json.dumps(sources, sort_keys=True, separators=(',', ':')).encode()
    envelope = {'sources': base64.b64encode(payload).decode('ascii'),
                'digest': hashlib.sha256(payload).hexdigest(),
                'request': {'operation': 'inspect', 'management_user': management_user,
                            'server_address': server_address, 'server_port': str(server_port)}}
    data = json.dumps(envelope, separators=(',', ':')).encode()
    if len(data) > MAX_REQUEST:
        raise ValueError('inspection request too large')
    return data


async def inspect_ssh(executor, management_user, server_address, server_port):
    """Inspect over an existing root SSH connection with a trusted endpoint."""
    if executor.use_sudo or getattr(executor, 'bootstrap_user', None) != 'root':
        raise ValueError('inspection requires the original root SSH shell')
    import shlex
    command = 'python3 -I -S -c ' + shlex.quote(_LOADER)
    result = await executor.run(command, stdin=build_request(
        management_user, server_address, server_port), check=False)
    if result.rc or len(result.out.encode()) > MAX_RESPONSE or result.err:
        raise ValueError('remote inspection refused')
    try:
        response = json.loads(result.out)
        context = response['context']
        digest = hashlib.sha256(json.dumps(context, sort_keys=True,
                                separators=(',', ':')).encode()).hexdigest()
        if set(response) != {'path', 'context', 'digest'} or response['path'] != '/root/.ssh/authorized_keys':
            raise ValueError
        if response['digest'] != digest:
            raise ValueError
        return response
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError('invalid inspection response') from exc


_ENGINE_MODULES = ('provision_cleanup_inspect', 'provision_cleanup_binding',
                   'provision_journal', 'provision_cleanup_core', 'provision_cleanup_engine')

_ENGINE_LOADER = r"""import base64,hashlib,json,os,sys,types
def fail():
 print('{"error":"operation refused"}')
 sys.exit(1)
try:
 raw=sys.stdin.buffer.read(400001)
 if len(raw)>400000: fail()
 envelope=json.loads(raw)
 if set(envelope)!={'sources','digest','request'}: fail()
 payload=base64.b64decode(envelope['sources'],validate=True)
 if hashlib.sha256(payload).hexdigest()!=envelope['digest']: fail()
 sources=json.loads(payload)
 names=('provision_cleanup_inspect','provision_cleanup_binding','provision_journal','provision_cleanup_core','provision_cleanup_engine')
 if set(sources)!=set(names): fail()
 package=types.ModuleType('cleanup_bundle'); package.__path__=[]
 sys.modules['cleanup_bundle']=package
 for name in names:
  module=types.ModuleType('cleanup_bundle.'+name)
  module.__package__='cleanup_bundle'
  sys.modules[module.__name__]=module
  exec(compile(sources[name],name,'exec'),module.__dict__)
 result=module.dispatch(envelope['request'])
 output=json.dumps(result,separators=(',',':'))
 if len(output.encode())>(72000 if envelope['request'].get('operation')=='read_preimage' else 8192): fail()
 print(output)
except Exception:
 fail()
"""


_CAPTURE_LOADER = _ENGINE_LOADER.replace(
    "result=module.dispatch(envelope['request'])",
    """request=envelope['request']
 connection=os.environ.get('SSH_CONNECTION','')
 fields=connection.split()
 if len(fields)!=4: fail()
 if request.get('operation') in ('inspect','read_preimage'):
  if set(request)!={'operation','management_user'}: fail()
  binding=sys.modules['cleanup_bundle.provision_cleanup_binding']
  result=binding.bind('root',request['management_user'],fields[2],fields[3],max_bytes=48000 if request['operation']=='read_preimage' else None)
  if request['operation']=='read_preimage':
   core=sys.modules['cleanup_bundle.provision_cleanup_core']
   with core._target('/root/.ssh/authorized_keys') as (_,_,info,content):
    inspection=result['context']['inspection']
    if (info.st_dev,info.st_ino,len(content),hashlib.sha256(content).hexdigest()) != (inspection['device'],inspection['inode'],inspection['size'],inspection['sha256']): fail()
    result['preimage']=base64.b64encode(content).decode('ascii')
 else:
  if request.get('connection') is not None: fail()
  request['connection']={'ssh_connection':connection,'server_address':fields[2],'server_port':fields[3]}
  result=module.dispatch(request)""",
)


def build_operation_request(request):
    """Bundle the standard-library engine and a trusted operation request."""
    sources = {name: Path(__file__).with_name(name + '.py').read_text(encoding='utf-8')
               for name in _ENGINE_MODULES}
    payload = json.dumps(sources, sort_keys=True, separators=(',', ':')).encode()
    data = json.dumps({'sources': base64.b64encode(payload).decode('ascii'),
                       'digest': hashlib.sha256(payload).hexdigest(),
                       'request': request}, separators=(',', ':')).encode()
    if len(data) > 400000:
        raise ValueError('operation request too large')
    return data


@dataclass(frozen=True)
class PreimageRead:
    path: str
    context: dict
    digest: str
    preimage: bytes = field(repr=False)


@dataclass(frozen=True)
class CleanupPlan:
    """Trusted local intent and exact images for the fixed root target."""
    intent_id: str
    intent_digest: str
    context: dict
    preimage: bytes = field(repr=False)
    postimage: bytes = field(repr=False)
    pre: str
    post: str
    keys: tuple
    bootstrap_key: str = field(repr=False)
    management_key: str = field(repr=False)


def _operation_request(operation, plan):
    from .provision_bootstrap_cleanup import key_identity, plan_key_removal

    if not isinstance(plan, CleanupPlan):
        raise TypeError('validated cleanup plan required')
    if not isinstance(plan.preimage, bytes) or not isinstance(plan.postimage, bytes):
        raise TypeError('invalid cleanup images')
    postimage, _ = plan_key_removal(plan.preimage, plan.bootstrap_key, plan.management_key)
    identities = [hashlib.sha256(b' '.join(key_identity(key))).hexdigest()
                  for key in (plan.bootstrap_key, plan.management_key)]
    if (postimage != plan.postimage or tuple(identities) != tuple(plan.keys) or
            hashlib.sha256(plan.preimage).hexdigest() != plan.pre or
            hashlib.sha256(plan.postimage).hexdigest() != plan.post):
        raise ValueError('cleanup plan differs from intent')
    identity = {'intent_id': plan.intent_id, 'context': plan.context, 'keys': identities,
                'pre': plan.pre, 'post': plan.post}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(',', ':'),
                                       allow_nan=False).encode()).hexdigest()
    if digest != plan.intent_digest:
        raise ValueError('cleanup intent digest mismatch')
    return {'operation': operation, **identity, 'intent_digest': digest, 'connection': None,
            'preimage': base64.b64encode(plan.preimage).decode('ascii'),
            'postimage': base64.b64encode(plan.postimage).decode('ascii')}


class SshCleanupClient:
    """Operate over a caller-owned, retained SshExecutor connection."""

    def __init__(self, executor, *, timeout=30):
        if timeout <= 0 or executor.conn is None:
            raise ValueError('connected executor and positive timeout required')
        self.executor = executor
        self.timeout = timeout

    async def _invoke(self, request):
        data = build_operation_request(request)
        response_limit = MAX_PREIMAGE_RESPONSE if request.get('operation') == 'read_preimage' else MAX_RESPONSE
        python = 'python3 -I -S -c ' + shlex.quote(_CAPTURE_LOADER)
        prefix = 'test -n "$SSH_CONNECTION" && exec '
        if self.executor.use_sudo:
            command = prefix + 'sudo -n env SSH_CONNECTION="$SSH_CONNECTION" ' + python
        else:
            command = prefix + python
        process = None

        async def read_bounded(stream, limit):
            result = bytearray()
            while True:
                chunk = await stream.read(min(4096, limit + 1 - len(result)))
                if not chunk:
                    return bytes(result)
                if len(result) + len(chunk) > limit:
                    raise ValueError('remote response too large')
                result.extend(chunk)

        async def exchange():
            nonlocal process
            process = await self.executor.conn.create_process(command, encoding=None, window=response_limit + 1, max_pktsize=response_limit + 1)

            async def write():
                for offset in range(0, len(data), 16384):
                    process.stdin.write(data[offset:offset + 16384])
                    await process.stdin.drain()
                process.stdin.write_eof()

            async with asyncio.TaskGroup() as group:
                group.create_task(write())
                out = group.create_task(read_bounded(process.stdout, response_limit))
                err = group.create_task(read_bounded(process.stderr, MAX_RESPONSE))
                group.create_task(process.wait_closed())
            if process.exit_status != 0 or err.result():
                raise ValueError('remote operation refused')
            try:
                return json.loads(out.result())
            except (ValueError, UnicodeDecodeError):
                raise ValueError('invalid remote response') from None

        try:
            return await asyncio.wait_for(exchange(), self.timeout)
        except BaseException:
            if process is not None:
                try:
                    process.terminate()
                except Exception:  # noqa: BLE001, S110
                    pass
            raise
        finally:
            if process is not None:
                process.close()

    async def inspect(self, management_user):
        if not isinstance(management_user, str) or not management_user:
            raise ValueError('management user required')
        response = await self._invoke({'operation': 'inspect', 'management_user': management_user})
        try:
            context = response['context']
            digest = hashlib.sha256(json.dumps(context, sort_keys=True,
                                    separators=(',', ':')).encode()).hexdigest()
            if (set(response) != {'path', 'context', 'digest'} or
                    response['path'] != '/root/.ssh/authorized_keys' or response['digest'] != digest):
                raise ValueError
            return response
        except (TypeError, KeyError, ValueError) as exc:
            raise ValueError('invalid inspection response') from exc

    async def read_preimage(self, management_user):
        """Return the guarded root key file and its bound inspection context."""
        if not isinstance(management_user, str) or not management_user:
            raise ValueError('management user required')
        response = await self._invoke({'operation': 'read_preimage', 'management_user': management_user})
        try:
            if not isinstance(response, dict) or set(response) != {'path', 'context', 'digest', 'preimage'}:
                raise ValueError
            context = response['context']
            if not isinstance(context, dict) or set(context) != {
                    'account', 'management_user', 'connection', 'policy', 'inspection'}:
                raise ValueError
            account, connection, policy = (context[key] for key in ('account', 'connection', 'policy'))
            if (not isinstance(account, dict) or set(account) != {'name', 'uid', 'gid', 'home'} or
                    account != {'name': 'root', 'uid': 0, 'gid': 0, 'home': '/root'} or
                    type(account['uid']) is not int or type(account['gid']) is not int or
                    not isinstance(connection, dict) or set(connection) != {
                        'client', 'client_port', 'server', 'server_port'} or
                    any(not isinstance(connection[key], str) for key in ('client', 'server')) or
                    any(type(connection[key]) is not int or not 1 <= connection[key] <= 65535
                        for key in ('client_port', 'server_port')) or
                    not isinstance(policy, dict) or set(policy) != {
                        'usedns', 'authorizedkeyscommand', 'authorizedkeysfile'} or
                    policy['usedns'] != 'no' or policy['authorizedkeyscommand'] != 'none' or
                    policy['authorizedkeysfile'] not in (['.ssh/authorized_keys'],
                        ['.ssh/authorized_keys', '.ssh/authorized_keys2'])):
                raise ValueError
            inspection = context['inspection']
            if not isinstance(inspection, dict) or set(inspection) != {'path', 'device', 'inode', 'size', 'sha256'}:
                raise ValueError
            encoded = response['preimage']
            if not isinstance(encoded, str) or len(encoded) > 64000:
                raise ValueError
            content = base64.b64decode(encoded, validate=True)
            digest = hashlib.sha256(json.dumps(context, sort_keys=True, separators=(',', ':'),
                                               allow_nan=False).encode()).hexdigest()
            path = '/root/.ssh/authorized_keys'
            if (response['path'] != path or inspection['path'] != path or
                    context['management_user'] != management_user or response['digest'] != digest or
                    base64.b64encode(content).decode('ascii') != encoded or len(content) > MAX_PREIMAGE or
                    type(inspection['size']) is not int or inspection['size'] != len(content) or
                    any(type(inspection[key]) is not int or inspection[key] < 0 for key in ('device', 'inode')) or
                    inspection['sha256'] != hashlib.sha256(content).hexdigest()):
                raise ValueError
            return PreimageRead(path, context, digest, content)
        except (ValueError, KeyError, TypeError, UnicodeError):
            raise ValueError('invalid preimage response') from None

    async def _operation(self, operation, plan):
        response = await self._invoke(_operation_request(operation, plan))
        allowed = {'prepare': {'prepared'}, 'apply': {'applied', 'already_applied'},
                   'confirm': {'already_applied'}, 'status': {'unprepared', 'preimage', 'postimage'},
                   'rollback': {'restored', 'already_restored'}}
        if not isinstance(response, dict) or set(response) != {'status'} or response['status'] not in allowed[operation]:
            raise ValueError('invalid operation response')
        return response['status']

    async def prepare(self, plan):
        return await self._operation('prepare', plan)

    async def apply(self, plan):
        return await self._operation('apply', plan)

    async def confirm(self, plan):
        return await self._operation('confirm', plan)

    async def status(self, plan):
        return await self._operation('status', plan)

    async def rollback(self, plan):
        return await self._operation('rollback', plan)
