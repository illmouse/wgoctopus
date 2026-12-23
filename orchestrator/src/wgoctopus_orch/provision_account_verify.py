"""Read-only verification of the account installer's published handoff.

This is a point-in-time inspection, not proof of SSH access or authorization
for a later action.
"""

import hashlib
import json
import os
import pwd
import re
import stat

from . import provision_journal

_LIMIT = 131072
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _directory(path, *, owner=0, group=None, mode=None):
    if not isinstance(path, str) or not path.startswith('/') or path == '/':
        raise ValueError('unsafe directory path')
    parts = path[1:].split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise ValueError('unsafe directory path')
    fd = os.open('/', _DIR_FLAGS)
    try:
        for index, part in enumerate(parts):
            provision_journal._check(fd, directory=True)
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            if index == len(parts) - 1:
                info = os.fstat(fd)
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner
                        or (group is not None and info.st_gid != group)
                        or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
                    raise ValueError('unsafe directory')
                if any(a.startswith('system.posix_acl_') for a in os.listxattr(fd)):
                    raise ValueError('directory ACLs are unsupported')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read(directory, name, uid, gid=None):
    fd = os.open(name, _FILE_FLAGS, dir_fd=directory)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or (gid is not None and info.st_gid != gid) or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError('unsafe file')
        if any(a.startswith('system.posix_acl_') for a in os.listxattr(fd)):
            raise ValueError('file ACLs are unsupported')
        with os.fdopen(fd, 'rb', closefd=False) as source:
            content = source.read(_LIMIT + 1)
        if len(content) > _LIMIT:
            raise ValueError('file exceeds size limit')
        return content
    finally:
        os.close(fd)


def verify_account(name, restricted_key, state_root='/var/lib/wgoctopus/provision-accounts'):
    """Verify a published account record and its exact restricted key file."""
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or name in ('.', '..'):
        raise ValueError('unsafe account name')
    if (not isinstance(restricted_key, bytes) or not restricted_key
            or b'\n' in restricted_key.rstrip(b'\n') or b'\r' in restricted_key
            or b'\0' in restricted_key):
        raise ValueError('invalid restricted key')
    expected = restricted_key.rstrip(b'\n') + b'\n'
    state = _directory(os.fspath(state_root), mode=0o700)
    try:
        record = json.loads(_read(state, name + '.json', 0))
    finally:
        os.close(state)
    if (not isinstance(record, dict) or set(record) !=
            {'version', 'name', 'home', 'uid', 'gid', 'fingerprint', 'phase'}
            or type(record['version']) is not int or record['version'] != 1
            or record['name'] != name or record['phase'] != 'handoff'
            or type(record['uid']) is not int or record['uid'] <= 0
            or type(record['gid']) is not int or record['gid'] <= 0
            or record['fingerprint'] != hashlib.sha256(expected).hexdigest()):
        raise ValueError('account journal mismatch')
    account = pwd.getpwnam(name)
    if (account.pw_name != name or (account.pw_uid, account.pw_gid, account.pw_dir) !=
            (record['uid'], record['gid'], record['home'])
            or pwd.getpwuid(account.pw_uid) != account):
        raise ValueError('account identity mismatch')
    home = _directory(account.pw_dir, owner=account.pw_uid, group=account.pw_gid, mode=0o700)
    try:
        ssh = os.open('.ssh', _DIR_FLAGS, dir_fd=home)
        try:
            info = os.fstat(ssh)
            if (info.st_uid != account.pw_uid or info.st_gid != account.pw_gid
                    or stat.S_IMODE(info.st_mode) != 0o700
                    or any(a.startswith('system.posix_acl_') for a in os.listxattr(ssh))):
                raise ValueError('unsafe ssh directory')
            actual = _read(ssh, 'authorized_keys', account.pw_uid, account.pw_gid)
        finally:
            os.close(ssh)
    finally:
        os.close(home)
    if actual != expected:
        raise ValueError('authorized keys mismatch')
    return record
