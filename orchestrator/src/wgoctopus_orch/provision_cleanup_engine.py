"""Trusted, bundled retirement operations for the fixed root key file."""
import base64
import hashlib
import json
import os
import re
import uuid

from . import provision_cleanup_binding as binding
from . import provision_cleanup_core as core
from . import provision_journal

_STATE = '/root/.wgoctopus-cleanup'


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _resolve(context, connection):
    resolved = binding.bind('root', context['management_user'],
                            connection['server_address'], str(connection['server_port']))
    actual = resolved['context']
    stable = {name: actual[name] for name in ('account', 'management_user', 'policy')}
    if stable != context or resolved['path'] != '/root/.ssh/authorized_keys':
        raise ValueError('binding changed')
    return resolved['path'], _STATE


def dispatch(request):
    expected = {'operation', 'intent_id', 'intent_digest', 'context', 'connection',
                'preimage', 'postimage', 'pre', 'post', 'keys'}
    if not isinstance(request, dict) or set(request) != expected:
        raise ValueError('invalid request')
    action = request['operation']
    if action not in ('prepare', 'apply', 'status', 'rollback', 'apply_exact'):
        raise ValueError('invalid operation')
    intent = request['intent_id']
    if not isinstance(intent, str) or str(uuid.UUID(intent)) != intent:
        raise ValueError('invalid intent identifier')
    context = request['context']
    if not isinstance(context, dict) or set(context) != {'account', 'management_user', 'policy'}:
        raise ValueError('invalid context')
    connection = request['connection']
    if not isinstance(connection, dict) or set(connection) != {'ssh_connection', 'server_address', 'server_port'}:
        raise ValueError('invalid connection')
    if os.environ.get('SSH_CONNECTION') != connection['ssh_connection']:
        raise ValueError('connection changed')
    keys = request['keys']
    if (not isinstance(keys, list) or len(keys) != 2 or
            any(not isinstance(key, str) or not re.fullmatch('[0-9a-f]{64}', key) for key in keys) or
            keys[0] == keys[1]):
        raise ValueError('invalid key identities')
    images = []
    for name in ('pre', 'post'):
        digest = request[name]
        if not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest):
            raise ValueError('invalid digest')
        image = base64.b64decode(request[name + 'image'], validate=True)
        if len(image) > 48000 or _hash(image) != digest:
            raise ValueError('image digest mismatch')
        images.append(image)
    if images[0] == images[1]:
        raise ValueError('unchanged image')
    identity = {'intent_id': intent, 'context': context, 'keys': keys,
                'pre': request['pre'], 'post': request['post']}
    if request['intent_digest'] != _hash(_canonical(identity)):
        raise ValueError('intent digest mismatch')
    path, state = _resolve(context, connection)
    if action == 'apply_exact':
        return {'status': core._apply_exact(path, keys, *images)}
    account = 'i' + _hash(intent.encode())[:31]
    if action == 'status':
        with core._target_lock(path):
            try:
                core._state_check(state, account)
            except FileNotFoundError:
                core._state_check(state, account, allow_missing=True)
                return {'status': 'unprepared'}
            with provision_journal.open_journal(state, account) as journal:
                record = journal.load()
            if record is None:
                return {'status': 'unprepared'}
            with core._target(path) as (directory, _name, info, content):
                parent = os.fstat(directory)
                if (record.get('version') != 1 or record.get('path') != path or
                        record.get('keys') != identity or record.get('pre') != request['pre'] or
                        record.get('post') != request['post'] or
                        record.get('preimage') != request['preimage'] or
                        record.get('postimage') != request['postimage'] or
                        record.get('device') != info.st_dev or
                        record.get('directory_device') != parent.st_dev or
                        record.get('directory_inode') != parent.st_ino or
                        record.get('mode') != (info.st_mode & 0o7777)):
                    raise ValueError('journal identity mismatch')
                digest = _hash(content)
                if digest not in (request['pre'], request['post']):
                    raise ValueError('target changed')
            return {'status': 'preimage' if digest == request['pre'] else 'postimage'}
    result = core._run(action, state, account, path, identity, *images)
    return {'status': result}
