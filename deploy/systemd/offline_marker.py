"""Isolated marker primitives; not an update or recovery entry point.

Callers must independently serialize all writers and validate their directories.
"""
import json
import os
import re
import secrets
import stat

from offline_state import snapshot
from update_lock import MARKER

_DIGEST = re.compile(r'[0-9a-f]{64}\Z')
_MAX_MARKER = 4096


def _digest(value):
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise ValueError('invalid SHA-256')
    return value


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate marker key')
        result[key] = value
    return result


def validate(marker):
    if not isinstance(marker, dict) or set(marker) != {'version', 'a', 'b', 'state'}:
        raise ValueError('unknown marker format')
    if type(marker['version']) is not int or marker['version'] != 1:
        raise ValueError('unsupported marker version')
    _digest(marker['a'])
    _digest(marker['b'])
    state = marker['state']
    if not isinstance(state, dict) or set(state) != {'present', 'sha256'} or type(state['present']) is not bool:
        raise ValueError('invalid state snapshot')
    if state['present']:
        _digest(state['sha256'])
    elif state['sha256'] is not None:
        raise ValueError('invalid absent state snapshot')
    return marker


def encode(marker):
    return (json.dumps(validate(marker), sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')


def read(sfd):
    fd = os.open(MARKER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=sfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > _MAX_MARKER:
            raise ValueError('unsafe marker')
        data = b''
        while len(data) <= _MAX_MARKER:
            chunk = os.read(fd, _MAX_MARKER + 1 - len(data))
            if not chunk:
                break
            data += chunk
        if len(data) > _MAX_MARKER:
            raise ValueError('marker too large')
        after = os.fstat(fd)
        current = os.stat(MARKER, dir_fd=sfd, follow_symlinks=False)
        identity = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
        if identity(st) != identity(after) or (after.st_dev, after.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError('marker changed while reading')
        return validate(json.loads(data, object_pairs_hook=_object))
    finally:
        os.close(fd)


def verify_recovery(sfd, trusted_a, trusted_b):
    """Validate evidence only; never change binaries, marker, or state."""
    _digest(trusted_a)
    _digest(trusted_b)
    marker = read(sfd)
    if marker['a'] != trusted_a or marker['b'] != trusted_b:
        raise ValueError('marker differs from independent trusted digests')
    if snapshot(sfd, pending=True) != marker['state']:
        raise ValueError('state changed since snapshot')
    return marker


def publish_bytes(dfd, name, data, mode=0o600):
    """Publish a synced complete file without replacing an existing name."""
    if not name or name in ('.', '..') or '/' in name:
        raise ValueError('invalid target name')
    temp = '.offline-' + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dfd)
    try:
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError('short write')
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.link(temp, name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
        os.fsync(dfd)
    finally:
        os.unlink(temp, dir_fd=dfd)
        os.fsync(dfd)
