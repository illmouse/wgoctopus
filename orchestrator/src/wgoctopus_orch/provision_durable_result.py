"""Durable, fail-closed result for cooperating, synchronous operations.

Use only in a trusted, private directory on a local filesystem with working flock
and fsync. This protocol cannot establish quiescence of legacy operations or
protect against callbacks which detach work or modify the protocol files.

Remote file creation requires an explicit root-owned trusted root. Every
component from / must be root-owned and not group/other writable; protocol and
target directories must be root-owned mode 0700. Root-controlled writers outside
the protocol are not serialized.
"""

import base64
import fcntl
import hashlib
import inspect
import json
import os
import posixpath
import shlex
import stat
import sys
from pathlib import Path


class DurableResultError(RuntimeError):
    """The operation cannot be safely started or its result cannot be trusted."""


def _is_async_callable(callback):
    return inspect.iscoroutinefunction(callback) or (
        callable(callback) and inspect.iscoroutinefunction(type(callback).__call__)
    )


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _read(directory_fd, name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise DurableResultError('untrusted protocol file')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def _call_sync(callback, *args):
    result = callback(*args)
    if inspect.isawaitable(result):
        close = getattr(result, 'close', None)
        if close is not None:
            close()
        raise DurableResultError('durable operation callbacks must be synchronous')
    return result


def _create(directory_fd, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory_fd)
    try:
        os.fchmod(fd, 0o600)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise DurableResultError('untrusted protocol file')
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(directory_fd)


def execute(directory, intent, validate, mutate, *, verify_result=None,
            _require_result=False, _on_result=None, _directory_fd=None):
    """Run once, or return the persisted result for the exact same intent.

    The caller supplies node/credential identity, operation and initial state in
    intent, and must verify actual state inside validate. A pending record is
    retained after failure unless a matching durable result was committed. Other
    pending operations require independent reconciliation. Both callbacks
    must finish all work synchronously and never release or bypass this guard.
    If provided, verify_result checks the saved outcome under the same guard
    before a replay is accepted or a pending marker is removed.
    """
    callbacks = (validate, mutate, verify_result, _on_result)
    if any(callback is not None and _is_async_callable(callback) for callback in callbacks):
        raise DurableResultError('durable operation callbacks must be synchronous')
    intent_bytes = _encode(intent)
    owns_fd = _directory_fd is None
    directory_fd = (_directory_fd if _directory_fd is not None else
                    os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
    try:
        info = os.fstat(directory_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise DurableResultError('protocol directory must be private and owned by the executing user')
        try:
            os.stat('lock', dir_fd=directory_fd, follow_symlinks=False)
            new_lock = False
        except FileNotFoundError:
            new_lock = True
        lock_fd = os.open('lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600,
                          dir_fd=directory_fd)
        try:
            lock_info = os.fstat(lock_fd)
            if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.geteuid()
                    or lock_info.st_nlink != 1):
                raise DurableResultError('untrusted guard lock')
            if new_lock:
                os.fchmod(lock_fd, 0o600)
            if stat.S_IMODE(os.fstat(lock_fd).st_mode) != 0o600:
                raise DurableResultError('untrusted guard lock')
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise DurableResultError('guard is already held') from exc
            pending = _read(directory_fd, 'pending')
            saved = _read(directory_fd, 'result')
            if pending is not None and (saved is None or pending != intent_bytes):
                raise DurableResultError('unresolved operation; manual reconciliation required')
            if saved is not None:
                try:
                    record = json.loads(saved)
                    if not isinstance(record, dict) or set(record) != {'intent', 'result'}:
                        raise ValueError('invalid record')
                    if _encode(record['intent']) != intent_bytes:
                        raise DurableResultError('intent mismatch')
                    if verify_result is not None:
                        _call_sync(verify_result, record['result'])
                    if pending is not None:
                        # A crash may have interrupted result creation before fsync.
                        result_fd = os.open('result', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
                        try:
                            os.fsync(result_fd)
                        finally:
                            os.close(result_fd)
                        os.fsync(directory_fd)
                        os.unlink('pending', dir_fd=directory_fd)
                        os.fsync(directory_fd)
                    if _on_result is not None:
                        return _call_sync(_on_result, directory_fd, record['result'])
                    return record['result']
                except (ValueError, TypeError, UnicodeError) as exc:
                    raise DurableResultError('invalid durable result') from exc
            if _require_result:
                raise DurableResultError('predecessor has no durable result')
            _create(directory_fd, 'pending', intent_bytes)
            _call_sync(validate)
            result = _call_sync(mutate)
            if verify_result is not None:
                _call_sync(verify_result, result)
            record = _encode({'intent': json.loads(intent_bytes), 'result': result})
            _create(directory_fd, 'result', record)
            os.unlink('pending', dir_fd=directory_fd)
            os.fsync(directory_fd)
            return result
        finally:
            os.close(lock_fd)
    finally:
        if owns_fd:
            os.close(directory_fd)


def execute_after(directory, predecessor_intent, intent, verify_predecessor,
                  validate, mutate, *, verify_result):
    """Run one bound successor while retaining the completed predecessor's guard.

    Only cooperating synchronous operations belong in this chain. The caller
    must independently establish that no untracked older work exists. Both
    intents must carry the same lowercase SHA-256 digest of the no-effect
    history evidence. This binds that evidence identity to the remote successor;
    it does not validate the evidence or establish quiescence. An unknown or
    interrupted predecessor is not proof of quiescence.
    """
    if (not isinstance(predecessor_intent, dict) or not isinstance(intent, dict)
            or not callable(verify_predecessor) or not callable(verify_result)):
        raise DurableResultError('invalid successor proof')
    if any(_is_async_callable(callback) for callback in
           (verify_predecessor, validate, mutate, verify_result)):
        raise DurableResultError('durable operation callbacks must be synchronous')
    for key in ('node', 'credential'):
        if (not isinstance(intent.get(key), str) or not intent[key]
                or predecessor_intent.get(key) != intent[key]):
            raise DurableResultError(f'successor {key} mismatch')
    history = predecessor_intent.get('history_sha256')
    if (not isinstance(history, str) or len(history) != 64
            or any(char not in '0123456789abcdef' for char in history)
            or intent.get('history_sha256') != history):
        raise DurableResultError('successor no-effect history evidence mismatch')
    successor = _encode(intent)

    def run_successor(directory_fd, _result):
        bound = _read(directory_fd, 'successor')
        if bound is None:
            _create(directory_fd, 'successor', successor)
        elif bound != successor:
            raise DurableResultError('successor intent mismatch')
        try:
            os.mkdir('next', 0o700, dir_fd=directory_fd)
            next_fd = os.open('next', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                              dir_fd=directory_fd)
            try:
                os.fchmod(next_fd, 0o700)
                next_info = os.fstat(next_fd)
                if (next_info.st_uid != os.geteuid()
                        or stat.S_IMODE(next_info.st_mode) != 0o700):
                    raise DurableResultError('protocol directory must be private and owned by the executing user')
            finally:
                os.close(next_fd)
            os.fsync(directory_fd)
        except FileExistsError:
            pass
        return execute(os.path.join(directory, 'next'), intent, validate, mutate,
                       verify_result=verify_result)

    def missing():
        raise DurableResultError('predecessor has no durable result')

    return execute(directory, predecessor_intent, missing, missing,
                   verify_result=verify_predecessor, _require_result=True,
                   _on_result=run_successor)


def create_private_file(directory, target_directory, name, content, identity):
    """Create one private file synchronously under a cooperating guard.

    This primitive does not establish a node's history or authorize recovery.
    The target directory must be private and owned by the executing user.
    Interrupted operations remain pending and require manual reconciliation.
    """
    if (not isinstance(name, str) or not name or name in ('.', '..')
            or '/' in name or '\x00' in name):
        raise DurableResultError('invalid target name')
    if not isinstance(content, bytes) or len(content) > 1024 * 1024:
        raise DurableResultError('invalid file content')
    if not isinstance(identity, str) or not identity:
        raise DurableResultError('missing identity')
    target_fd = os.open(target_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        protocol_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except Exception:
        os.close(target_fd)
        raise
    try:
        target_info = os.fstat(target_fd)
        protocol_info = os.fstat(protocol_fd)
        if (target_info.st_dev, target_info.st_ino) == (protocol_info.st_dev, protocol_info.st_ino):
            raise DurableResultError('protocol and target directories must be distinct')
        info = os.fstat(target_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise DurableResultError('target directory must be private and owned by the executing user')
        intent = {'operation': 'create_private_file', 'identity': identity,
                  'target_device': info.st_dev, 'target_inode': info.st_ino,
                  'name': name, 'initial_state': 'absent',
                  'content_sha256': hashlib.sha256(content).hexdigest()}

        def verify_directory():
            try:
                fd = os.open(target_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    current = os.fstat(fd)
                    if ((current.st_dev, current.st_ino) != (intent['target_device'], intent['target_inode'])
                            or current.st_uid != os.geteuid()
                            or stat.S_IMODE(current.st_mode) != 0o700):
                        raise DurableResultError('target directory changed')
                finally:
                    os.close(fd)
            except OSError as exc:
                raise DurableResultError('target directory changed') from exc

        def validate():
            verify_directory()
            try:
                os.stat(name, dir_fd=target_fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            raise DurableResultError('target already exists')

        def mutate():
            _create(target_fd, name, content)
            verify_directory()
            return {'created': True}

        def verify_result(result):
            verify_directory()
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=target_fd)
                try:
                    info = os.fstat(fd)
                    if (result != {'created': True} or not stat.S_ISREG(info.st_mode)
                            or info.st_uid != os.geteuid() or info.st_nlink != 1
                            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != len(content)):
                        raise DurableResultError('created file no longer matches durable result')
                    with os.fdopen(fd, 'rb', closefd=False) as stream:
                        if stream.read() != content:
                            raise DurableResultError('created file no longer matches durable result')
                finally:
                    os.close(fd)
            except OSError as exc:
                raise DurableResultError('created file no longer matches durable result') from exc
            verify_directory()

        return execute(directory, intent, validate, mutate, verify_result=verify_result,
                       _directory_fd=protocol_fd)
    finally:
        os.close(protocol_fd)
        os.close(target_fd)


def _trusted_path_parts(path):
    if not isinstance(path, str) or not path.startswith('/') or posixpath.normpath(path) != path:
        raise DurableResultError('paths must be canonical absolute paths')
    return tuple(part for part in path.split('/') if part)


def _open_trusted_directory(trusted_root, path):
    """Open a root-owned path without following links or trusting mutable ancestors."""
    root_parts = _trusted_path_parts(trusted_root)
    path_parts = _trusted_path_parts(path)
    if path_parts[:len(root_parts)] != root_parts:
        raise DurableResultError('path is outside trusted root')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        root_info = os.fstat(fd)
        if root_info.st_uid != 0 or root_info.st_mode & 0o022:
            raise DurableResultError('untrusted filesystem root')
        for part in path_parts:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise DurableResultError('untrusted path ancestor')
        info = os.fstat(fd)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise DurableResultError('protocol and target directories must be root-owned mode 0700')
        result, fd = fd, -1
        return result
    except OSError as exc:
        raise DurableResultError('cannot safely open trusted path') from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _create_private_file_anchored(trusted_root, directory, target_directory, name, content, identity):
    if (not isinstance(name, str) or not name or name in ('.', '..')
            or '/' in name or '\x00' in name):
        raise DurableResultError('invalid target name')
    if not isinstance(content, bytes) or len(content) > 1024 * 1024:
        raise DurableResultError('invalid file content')
    if not isinstance(identity, str) or not identity:
        raise DurableResultError('missing identity')
    protocol_fd = _open_trusted_directory(trusted_root, directory)
    try:
        target_fd = _open_trusted_directory(trusted_root, target_directory)
        try:
            protocol_info = os.fstat(protocol_fd)
            info = os.fstat(target_fd)
            if (info.st_dev, info.st_ino) == (protocol_info.st_dev, protocol_info.st_ino):
                raise DurableResultError('protocol and target directories must be distinct')
            intent = {'operation': 'create_private_file', 'identity': identity,
                      'target_device': info.st_dev, 'target_inode': info.st_ino,
                      'name': name, 'initial_state': 'absent',
                      'content_sha256': hashlib.sha256(content).hexdigest()}
            def validate():
                try:
                    os.stat(name, dir_fd=target_fd, follow_symlinks=False)
                except FileNotFoundError:
                    return
                raise DurableResultError('target already exists')
            def mutate():
                _create(target_fd, name, content)
                return {'created': True}
            def verify_result(result):
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=target_fd)
                    try:
                        file_info = os.fstat(fd)
                        if (result != {'created': True} or not stat.S_ISREG(file_info.st_mode)
                                or file_info.st_uid != 0 or file_info.st_nlink != 1
                                or stat.S_IMODE(file_info.st_mode) != 0o600
                                or file_info.st_size != len(content)):
                            raise DurableResultError('created file no longer matches durable result')
                        with os.fdopen(fd, 'rb', closefd=False) as stream:
                            if stream.read() != content:
                                raise DurableResultError('created file no longer matches durable result')
                    finally:
                        os.close(fd)
                except OSError as exc:
                    raise DurableResultError('created file no longer matches durable result') from exc
            return execute(None, intent, validate, mutate, verify_result=verify_result,
                           _directory_fd=protocol_fd)
        finally:
            os.close(target_fd)
    finally:
        os.close(protocol_fd)


def _remote_entry():
    raw = sys.stdin.buffer.read(1_500_001)
    if len(raw) > 1_500_000:
        raise DurableResultError('remote request is too large')
    request = json.loads(raw)
    if not isinstance(request, dict) or not isinstance(request.get('content'), str):
        raise DurableResultError('invalid remote request')
    content = base64.b64decode(request['content'], validate=True)
    if len(content) > 1024 * 1024:
        raise DurableResultError('invalid file content')
    result = _create_private_file_anchored(
        request['trusted_root'], request['directory'], request['target_directory'],
        request['name'], content, request['identity'])
    print(json.dumps(result, sort_keys=True))


async def create_remote_private_file(executor, trusted_root, directory, target_directory,
                                     name, content, identity):
    """Create at most one private file below a root-owned, non-writable tree.

    All components from / must be root-owned and not group/other writable.
    Root-controlled writers outside this protocol are not serialized.
    """
    if not isinstance(content, bytes) or len(content) > 1024 * 1024:
        raise DurableResultError('invalid file content')
    source = Path(__file__).read_text()
    program = source + '\n_remote_entry()\n'
    command = 'python3 -c ' + shlex.quote(program)
    request = {'trusted_root': trusted_root, 'directory': directory,
               'target_directory': target_directory, 'name': name, 'identity': identity,
               'content': base64.b64encode(content).decode('ascii')}
    result = await executor.run(command, stdin=_encode(request))
    try:
        return json.loads(result.out)
    except (ValueError, TypeError) as exc:
        raise DurableResultError('invalid remote durable result') from exc
