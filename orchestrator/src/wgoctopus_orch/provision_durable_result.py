"""Durable, fail-closed result for cooperating, synchronous remote operations.

Use only in a trusted, private directory on a local filesystem with working flock
and fsync. This protocol cannot establish quiescence of legacy operations or
protect against callbacks which detach work or modify the protocol files.
"""

import fcntl
import json
import os
import stat


class DurableResultError(RuntimeError):
    """The operation cannot be safely started or its result cannot be trusted."""


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _read(directory_fd, name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory_fd)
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


def _create(directory_fd, name, data):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory_fd)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(directory_fd)


def execute(directory, intent, validate, mutate):
    """Run once, or return the persisted result for the exact same intent.

    The caller supplies node/credential identity, operation and initial state in
    intent, and must verify actual state inside validate. A pending record is
    retained after failure unless a matching durable result was committed. Other
    pending operations require independent reconciliation. Both callbacks
    must finish all work synchronously and never release or bypass this guard.
    """
    intent_bytes = _encode(intent)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory_fd = os.open(directory, flags)
    try:
        info = os.fstat(directory_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise DurableResultError('protocol directory must be private and owned by the executing user')
        lock_fd = os.open('lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600,
                          dir_fd=directory_fd)
        try:
            lock_info = os.fstat(lock_fd)
            if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != os.geteuid()
                    or lock_info.st_nlink != 1 or lock_info.st_mode & 0o022):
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
                    return record['result']
                except (ValueError, TypeError, UnicodeError) as exc:
                    raise DurableResultError('invalid durable result') from exc
            _create(directory_fd, 'pending', intent_bytes)
            validate()
            result = mutate()
            record = _encode({'intent': json.loads(intent_bytes), 'result': result})
            _create(directory_fd, 'result', record)
            os.unlink('pending', dir_fd=directory_fd)
            os.fsync(directory_fd)
            return result
        finally:
            os.close(lock_fd)
    finally:
        os.close(directory_fd)

def create_private_file(directory, target_directory, name, content, identity):
    """Create one private file synchronously under a cooperating guard.

    This primitive does not establish a node's history or authorize recovery.
    The target directory must be private and owned by the executing user.
    Interrupted operations remain pending and require manual reconciliation.
    """
    import hashlib

    if (not isinstance(name, str) or not name or name in ('.', '..')
            or '/' in name or '\x00' in name):
        raise DurableResultError('invalid target name')
    if not isinstance(content, bytes) or len(content) > 1024 * 1024:
        raise DurableResultError('invalid file content')
    if not isinstance(identity, str) or not identity:
        raise DurableResultError('missing identity')
    target_fd = os.open(target_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(target_fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise DurableResultError('target directory must be private and owned by the executing user')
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

        return execute(directory, intent, validate, mutate)
    finally:
        os.close(target_fd)
