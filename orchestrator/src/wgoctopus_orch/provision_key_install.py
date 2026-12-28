"""Install a management key without replacing existing account data."""
import fcntl
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys


def open_home(path, uid):
    if not isinstance(path, str) or not path.startswith('/') or path == '/':
        raise ValueError('unsafe home path')
    parts = path[1:].split('/')
    if any(part in ('', '.', '..') for part in parts):
        raise ValueError('unsafe home path')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for part in parts:
            info = os.fstat(fd)
            if (info.st_uid != 0 or info.st_mode & 0o022 or
                    any(a.startswith('system.posix_acl_') for a in os.listxattr(fd))):
                raise ValueError('unsafe home ancestor')
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if (info.st_uid != uid or info.st_mode & 0o022 or
                any(a.startswith('system.posix_acl_') for a in os.listxattr(fd))):
            raise ValueError('unsafe home directory')
        return fd
    except BaseException:
        os.close(fd)
        raise


def create_account(name):
    for command in ('openssl', 'useradd', 'chpasswd', 'visudo'):
        if shutil.which(command) is None:
            raise ValueError(f'required command unavailable: {command}')
    password = secrets.token_urlsafe(32).encode('ascii')
    try:
        result = subprocess.run(['openssl', 'passwd', '-6', '-stdin'], input=password + b'\n',
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        password_hash = result.stdout.decode('ascii').strip()
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise ValueError('system password hashing failed') from None
    if not re.fullmatch(r'\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}', password_hash):
        raise ValueError('system password hashing failed')
    subprocess.run(['useradd', '-m', '-s', '/bin/bash', '--', name], check=True)
    try:
        subprocess.run(['chpasswd', '-e'], input=(name + ':' + password_hash + '\n').encode('ascii'),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    except (OSError, subprocess.SubprocessError):
        raise ValueError('management password installation failed; manual intervention required') from None


def validate_key(key):
    if not key or not key.rstrip(b'\n') or b'\n' in key.rstrip(b'\n') or b'\r' in key or b'\0' in key:
        raise ValueError('invalid authorized key line')


def create(name, key, state_root=None):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', name) or name == 'root':
        raise ValueError('unsafe account name')
    validate_key(key)
    key = key.rstrip(b'\n')
    try:
        account = pwd.getpwnam(name)
    except KeyError:
        create_account(name)
        account = pwd.getpwnam(name)
    if account.pw_uid == 0 or pwd.getpwuid(account.pw_uid) != account:
        raise ValueError('invalid account identity')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    home = open_home(account.pw_dir, account.pw_uid)
    try:
        info = os.fstat(home)
        if info.st_uid != account.pw_uid or info.st_mode & 0o022:
            raise ValueError('unsafe home directory')
        try:
            os.mkdir('.ssh', 0o700, dir_fd=home)
            os.chown('.ssh', account.pw_uid, account.pw_gid, dir_fd=home, follow_symlinks=False)
        except FileExistsError:
            pass
        ssh = os.open('.ssh', flags, dir_fd=home)
        try:
            info = os.fstat(ssh)
            if (info.st_uid != account.pw_uid or info.st_mode & 0o077 or
                    any(a.startswith('system.posix_acl_') for a in os.listxattr(ssh))):
                raise ValueError('unsafe ssh directory')
            try:
                fd = os.open('authorized_keys', os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=ssh)
                os.fchown(fd, account.pw_uid, account.pw_gid)
            except FileExistsError:
                fd = os.open('authorized_keys', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=ssh)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError('unsafe authorized_keys')
                if (info.st_uid != account.pw_uid or info.st_mode & 0o077 or
                        any(a.startswith('system.posix_acl_') for a in os.listxattr(fd))):
                    raise ValueError('unsafe authorized_keys permissions')
                fcntl.flock(fd, fcntl.LOCK_EX)
                with os.fdopen(fd, 'r+b', closefd=False) as target:
                    data = target.read()
                    if key not in data.splitlines():
                        target.seek(0, os.SEEK_END)
                        target.write((b'\n' if data and not data.endswith(b'\n') else b'') + key + b'\n')
                        target.flush()
                        os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            os.close(ssh)
    finally:
        os.close(home)


def install_management(name, key, policy_dir='/etc/sudoers.d'):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,32}', name) or name == 'root':
        raise ValueError('unsafe account name')
    validate_key(key)
    expected = (name + ' ALL=(ALL) NOPASSWD:ALL\n').encode()
    directory = os.open(policy_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if info.st_uid != 0 or info.st_mode & 0o022 or any(
                a.startswith('system.posix_acl_') for a in os.listxattr(directory)):
            raise ValueError('unsafe sudoers directory')
        filename = 'wgoctopus-' + name
        try:
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            trusted = False
        else:
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                        or stat.S_IMODE(info.st_mode) != 0o440 or info.st_nlink != 1
                        or any(a.startswith('system.posix_acl_') for a in os.listxattr(fd))
                        or os.read(fd, len(expected) + 1) != expected):
                    raise ValueError('sudoers collision; inspect existing policy manually')
                trusted = True
            finally:
                os.close(fd)
        try:
            pwd.getpwnam(name)
            exists = True
        except KeyError:
            exists = False
        if exists and not trusted:
            raise ValueError('existing account lacks trusted sudo policy; manual intervention required (partial installation cannot be retried automatically)')
        if not exists and trusted:
            raise ValueError('sudoers policy exists without account; manual intervention required')
        if not exists:
            create_account(name)
        create(name, key)
        if not exists:
            import secrets
            temporary = '.wgoctopus-' + secrets.token_hex(16)
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o440, dir_fd=directory)
            try:
                os.fchmod(fd, 0o440)
                with os.fdopen(fd, 'wb', closefd=False) as target:
                    target.write(expected)
                    target.flush()
                    os.fsync(fd)
                subprocess.run(['visudo', '-cf', os.path.join(policy_dir, temporary)], check=True)
                os.link(temporary, filename, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            finally:
                os.close(fd)
                os.unlink(temporary, dir_fd=directory)
    finally:
        os.close(directory)


if __name__ == '__main__':
    install_management(sys.argv[1], sys.stdin.buffer.read())
