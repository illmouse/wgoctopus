"""Read-only account inspection independent of the node-side journal.

This is a point-in-time inspection, not proof of SSH access or authorization
for a later action. It proves neither exclusive access nor account origin.
"""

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
                        or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
                        or info.st_mode & 0o022):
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
                or info.st_nlink != 1
                or info.st_mode & 0o077):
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
    """Verify account identity and presence of the restricted key."""
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or name in ('.', '..'):
        raise ValueError('unsafe account name')
    if (not isinstance(restricted_key, bytes) or not restricted_key
            or b'\n' in restricted_key.rstrip(b'\n') or b'\r' in restricted_key
            or b'\0' in restricted_key or not restricted_key.rstrip(b'\n')):
        raise ValueError('invalid restricted key')
    expected = restricted_key.rstrip(b'\n') + b'\n'
    try:
        account = pwd.getpwnam(name)
        reverse = pwd.getpwuid(account.pw_uid)
    except KeyError as exc:
        raise ValueError('account identity not found') from exc
    if account.pw_name != name or account.pw_uid <= 0 or account.pw_gid < 0 or reverse != account:
        raise ValueError('account identity mismatch')
    home = _directory(account.pw_dir, owner=account.pw_uid)
    try:
        try:
            ssh = os.open('.ssh', _DIR_FLAGS, dir_fd=home)
        except FileNotFoundError as exc:
            raise ValueError('authorized keys missing') from exc
        try:
            info = os.fstat(ssh)
            if (info.st_uid != account.pw_uid
                    or info.st_mode & 0o077
                    or any(a.startswith('system.posix_acl_') for a in os.listxattr(ssh))):
                raise ValueError('unsafe ssh directory')
            try:
                actual = _read(ssh, 'authorized_keys', account.pw_uid)
            except FileNotFoundError as exc:
                raise ValueError('authorized keys missing') from exc
        finally:
            os.close(ssh)
    finally:
        os.close(home)
    if expected.rstrip(b'\n') not in actual.splitlines():
        raise ValueError('authorized keys mismatch')
    return {'name': name, 'home': account.pw_dir, 'uid': account.pw_uid, 'gid': account.pw_gid}
