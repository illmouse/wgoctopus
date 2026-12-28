"""Local cleanup for trusted root and cooperating writers.

Target files must be root:root without xattrs, including security labels.
Parent default ACLs are refused. Cooperating writers lock the target parent;
uncooperative writers, malicious root and mount substitution are excluded.
The inode recheck is not atomic against uncooperative writers.
"""
import base64
import fcntl
import hashlib
import os
import secrets
import shlex
import stat
import subprocess
import tempfile
from contextlib import contextmanager

from . import provision_cleanup_inspect, provision_journal


class CleanupRefused(ValueError):
    pass

_FLAGS = os.O_CLOEXEC | os.O_NOFOLLOW


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _check(fd, directory=False):
    info = os.fstat(fd)
    valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid or info.st_uid != 0 or info.st_mode & 0o022 or (not directory and info.st_nlink != 1):
        raise CleanupRefused('untrusted file or directory')
    try:
        attrs = os.listxattr(fd)
    except (OSError, AttributeError) as exc:
        raise CleanupRefused('cannot inspect ACLs') from exc
    if (directory and any(name.startswith('system.posix_acl_') for name in attrs)) or (not directory and attrs):
        raise CleanupRefused('unsupported extended attributes')
    if not directory and info.st_gid != 0:
        raise CleanupRefused('target group must be root')
    return info


@contextmanager
def _target(path):
    path = os.fspath(path)
    if not os.path.isabs(path) or any(p in ('', '.', '..') for p in path[1:].split('/')):
        raise CleanupRefused('invalid target path')
    parts = path[1:].split('/')
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY | _FLAGS)
    try:
        for part in parts[:-1]:
            _check(directory, True)
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _FLAGS, dir_fd=directory)
            os.close(directory)
            directory = child
        _check(directory, True)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | _FLAGS, dir_fd=directory)
        try:
            info = _check(fd)
            with os.fdopen(fd, 'rb', closefd=False) as source:
                content = source.read(48001)
            if len(content) > 48000:
                raise CleanupRefused('target too large for journal')
            yield directory, parts[-1], info, content
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def _replace(directory, name, data, mode):
    temp = '.cleanup-' + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FLAGS, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), mode)
            _check(stream.fileno())
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temp, dir_fd=directory)
        except FileNotFoundError:
            pass


def _state_check(state, account, *, allow_missing=False):
    path = os.fspath(state)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | _FLAGS)
    try:
        _check(fd, True)
        for part in path[1:].split('/'):
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if allow_missing and part == path.split('/')[-1]:
                    return
                raise
            os.close(fd)
            fd = child
            _check(fd, True)
        for name in ('.lock', account + '.json'):
            try:
                child = os.open(name, os.O_RDONLY | os.O_NONBLOCK | _FLAGS, dir_fd=fd)
            except FileNotFoundError:
                continue
            try:
                _check(child)
            finally:
                os.close(child)
    finally:
        os.close(fd)


def _run_locked(action, state, account, path, identities, preimage=None, postimage=None):
    path = os.fspath(path)
    _state_check(state, account, allow_missing=True)
    with provision_journal.open_journal(state, account) as journal:
        _state_check(state, account)
        with _target(path) as (directory, name, info, content):
            record = journal.load()
            parent = os.fstat(directory)
            if record is None:
                if action != 'prepare':
                    raise CleanupRefused('durable preparation required')
                observed = provision_cleanup_inspect.inspect(path)
                if (observed['device'], observed['inode'], observed['sha256']) != (
                        info.st_dev, info.st_ino, _digest(content)):
                    raise CleanupRefused('inspection changed')
                if not isinstance(preimage, bytes) or not isinstance(postimage, bytes):
                    raise CleanupRefused('prepared images required')
                if content != preimage or len(postimage) > 48000:
                    raise CleanupRefused('preimage changed or postimage too large')
                post = postimage
                record = {'version': 1, 'path': path, 'device': info.st_dev,
                          'directory_device': parent.st_dev, 'directory_inode': parent.st_ino,
                          'mode': stat.S_IMODE(info.st_mode), 'keys': identities,
                          'preimage': base64.b64encode(content).decode('ascii'),
                          'postimage': base64.b64encode(post).decode('ascii'),
                          'pre': _digest(content), 'post': _digest(post)}
                journal.store(record)
                return 'prepared'
            try:
                pre = base64.b64decode(record['preimage'], validate=True)
                post = (base64.b64decode(record['postimage'], validate=True)
                        if 'postimage' in record else postimage)
                if not isinstance(post, bytes):
                    raise CleanupRefused('legacy journal requires validated postimage')
                matches = (record['version'] == 1 and record['path'] == path
                           and record['device'] == info.st_dev
                           and record['directory_device'] == parent.st_dev
                           and record['directory_inode'] == parent.st_ino
                           and record['mode'] == stat.S_IMODE(info.st_mode)
                           and record['keys'] == identities and record['pre'] == _digest(pre)
                           and record['post'] == _digest(post))
            except (KeyError, TypeError, ValueError) as exc:
                raise CleanupRefused('invalid journal') from exc
            if not matches:
                raise CleanupRefused('journal identity mismatch')
            if content not in (pre, post):
                raise CleanupRefused('target has changed')
            if 'postimage' not in record:
                if preimage != pre or len(post) > 48000:
                    raise CleanupRefused('legacy preimage mismatch')
                record['postimage'] = base64.b64encode(post).decode('ascii')
                journal.store(record)
            if _digest(content) not in (record['pre'], record['post']):
                raise CleanupRefused('target has changed')
            if action == 'prepare':
                return 'prepared'
            desired = post if action == 'apply' else pre
            if content == desired:
                os.fsync(directory)
                return 'already_applied' if action == 'apply' else 'already_restored'
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise CleanupRefused('target identity changed')
            _replace(directory, name, desired, record['mode'])
            return 'applied' if action == 'apply' else 'restored'


@contextmanager
def _target_lock(path):
    # Cooperating writers lock the parent independently of their journal path.
    with _target(path) as (directory, _name, _info, _content):
        fcntl.flock(directory, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(directory, fcntl.LOCK_UN)


def _run(action, state, account, path, identities, preimage=None, postimage=None):
    if action not in ('prepare', 'apply', 'rollback'):
        raise CleanupRefused('invalid cleanup action')
    with _target_lock(path):
        return _run_locked(action, state, account, path, identities, preimage, postimage)


def _validate_exact_key(key_type, encoded):
    # Only the fixed-length Ed25519 wire format is supported remotely.
    if key_type != b'ssh-ed25519':
        raise CleanupRefused('unsupported public key type')
    try:
        blob = base64.b64decode(encoded, validate=True)
        prefix = bytes.fromhex('0000000b') + key_type + bytes.fromhex('00000020')
        if base64.b64encode(blob) != encoded or len(blob) != 51 or not blob.startswith(prefix):
            raise CleanupRefused('invalid public key encoding')
        # SIGKILL can leave this private directory and its public key behind.
        with tempfile.TemporaryDirectory(prefix='wgoctopus-key-') as directory:
            path = os.path.join(directory, 'key.pub')
            with open(path, 'xb') as key_file:
                key_file.write(key_type + b' ' + encoded + bytes([10]))
            result = subprocess.run(['/usr/bin/ssh-keygen', '-l', '-f', path],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=5, check=False)
            if result.returncode:
                raise CleanupRefused('public key validation failed')
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise CleanupRefused('public key validation unavailable or invalid') from exc


def _apply_exact(path, identities, preimage, postimage):
    """Apply an exact single-line removal without accessing node-side state."""
    lines = preimage.splitlines(keepends=True)
    matches = []
    for index, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith(b'#'):
            continue
        try:
            fields = [part.encode('utf-8') for part in shlex.split(line.decode('utf-8'))]
        except (ValueError, UnicodeError) as exc:
            raise CleanupRefused('malformed authorized_keys line') from exc
        if len(fields) < 2 or fields[0] not in (
                b'ssh-ed25519', b'ssh-rsa', b'ecdsa-sha2-nistp256',
                b'ecdsa-sha2-nistp384', b'ecdsa-sha2-nistp521'):
            raise CleanupRefused('unsupported authorized_keys line')
        _validate_exact_key(*fields[:2])
        if any(field.startswith((b'ssh-', b'ecdsa-', b'sk-')) for field in fields[2:]):
            raise CleanupRefused('ambiguous authorized_keys line')
        if _digest(b' '.join(fields[:2])) == identities[0]:
            matches.append(index)
    if len(matches) != 1 or b''.join(lines[:matches[0]] + lines[matches[0] + 1:]) != postimage:
        raise CleanupRefused('removal does not match exact bootstrap key')
    with _target_lock(path):
        with _target(path) as (directory, name, info, content):
            if content == postimage:
                os.fsync(directory)
                return 'already_applied'
            if content != preimage:
                raise CleanupRefused('target has changed')
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise CleanupRefused('target identity changed')
            _replace(directory, name, postimage, stat.S_IMODE(info.st_mode))
            return 'applied'
