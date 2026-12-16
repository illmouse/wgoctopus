"""Remote first-install account and authorized_keys publisher."""

import fcntl
import hashlib
import json
import os
import secrets
import stat
import subprocess
import sys


def open_state_root(path):
    if not path.startswith('/') or any(p in ('', '.', '..') for p in path[1:].split('/')):
        raise ValueError('unsafe state root')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for part in path[1:].split('/'):
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError('unsafe state ancestor')
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            os.fsync(fd)
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('unsafe state directory')
        return fd
    except BaseException:
        os.close(fd)
        raise


def check_state_file(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError('unsafe state file')


def publish_state(directory, name, record):
    temporary = '.tmp-' + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    try:
        check_state_file(fd)
        with os.fdopen(fd, 'w', closefd=False) as target:
            json.dump(record, target, sort_keys=True)
            target.flush()
            os.fsync(fd)
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        os.close(fd)
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def command(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout


def create(name, key, state_root='/var/lib/wgoctopus/provision-accounts'):
    if not name or not all(c.isascii() and (c.isalnum() or c in '_-.') for c in name) or name in ('.', '..'):
        raise ValueError('unsafe account name')
    directory = open_state_root(state_root)
    try:
        lockfd = os.open('lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            check_state_file(lockfd)
            fcntl.flock(lockfd, fcntl.LOCK_EX)
            install(name, key, directory)
        finally:
            os.close(lockfd)
    finally:
        os.close(directory)


def install(name, key, statefd):
    if not key or b'\n' in key.rstrip(b'\n') or b'\r' in key or b'\0' in key:
        raise ValueError('invalid authorized key line')
    password_hash = subprocess.run(
        ['openssl', 'passwd', '-6', '-stdin'], input=secrets.token_hex(32),
        text=True, capture_output=True, check=True,
    ).stdout.strip()
    if not password_hash.startswith("$6$"):
        raise ValueError("invalid generated password hash")
    defaults = command('useradd', '-D')
    homes = [line[5:] for line in defaults.splitlines() if line.startswith('HOME=')]
    if len(homes) != 1:
        raise ValueError('cannot determine default home parent')
    parent = homes[0]
    if not parent.startswith('/') or parent == '/' or any(
        part in ('', '.', '..') for part in parent[1:].split('/')
    ):
        raise ValueError('unsafe home parent')
    if not name or '/' in name or name in ('.', '..'):
        raise ValueError('unsafe account name')
    home = parent + '/' + name
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open('/', flags)
    try:
        for part in ['', *parent[1:].split('/')]:
            if part:
                child = os.open(part, flags, dir_fd=directory)
                os.close(directory)
                directory = child
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError('home ancestor is not root controlled')
        filename = name + '.json'
        fingerprint = hashlib.sha256(key.rstrip(b'\n') + b'\n').hexdigest()
        try:
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=statefd)
        except FileNotFoundError:
            pending = None
        else:
            try:
                check_state_file(fd)
                with os.fdopen(fd, 'r', closefd=False) as source:
                    pending = json.load(source)
            finally:
                os.close(fd)
        lookup = subprocess.run(['getent', 'passwd', name], text=True, capture_output=True, check=False)
        if lookup.returncode not in (0, 2) or lookup.stderr or (lookup.returncode == 2 and lookup.stdout):
            raise ValueError('account lookup failed')
        if pending is None:
            if lookup.returncode == 0:
                raise ValueError('existing account lacks pending ownership proof')
            os.mkdir(name, 0o700, dir_fd=directory)
            os.fsync(directory)
            homefd = os.open(name, flags, dir_fd=directory)
        else:
            if (not isinstance(pending, dict) or set(pending) != {
                'version', 'name', 'home', 'uid', 'gid', 'fingerprint', 'phase'
            } or type(pending['version']) is not int or pending['version'] != 1
                    or type(pending['uid']) is not int or type(pending['gid']) is not int
                    or pending['uid'] <= 0 or pending['gid'] <= 0
                    or pending['name'] != name or pending['home'] != home
                    or pending['fingerprint'] != fingerprint or pending['phase'] != 'pending'
                    or lookup.returncode != 0):
                raise ValueError('journal mismatch or nonretryable phase')
            homefd = os.open(name, flags, dir_fd=directory)
        try:
            if pending is None:
                command('useradd', '-M', '-d', home, '-s', '/usr/sbin/nologin',
                        '-p', '!', '--', name)
            record = command('getent', 'passwd', name).splitlines()
            if len(record) != 1:
                raise ValueError('invalid passwd record')
            fields = record[0].split(':')
            if (len(fields) != 7 or fields[0] != name or fields[5] != home
                    or fields[6] != '/usr/sbin/nologin'
                    or any(not value.isascii() or not value.isdigit() or int(value) == 0
                           for value in fields[2:4])):
                raise ValueError('invalid passwd record')
            uid, gid = int(fields[2]), int(fields[3])
            if command('getent', 'passwd', str(uid)).splitlines() != record:
                raise ValueError('numeric UID lookup does not match account record')
            if pending is None:
                pending = {'version': 1, 'name': name, 'home': home, 'uid': uid,
                           'gid': gid, 'fingerprint': fingerprint, 'phase': 'pending'}
                publish_state(statefd, filename, pending)
            elif (uid, gid) != (pending['uid'], pending['gid']):
                raise ValueError('journal identity mismatch')
            info = os.fstat(homefd)
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700 or os.listdir(homefd):
                raise ValueError('pending home is not empty and root-owned')
            # Never retry automatically after publication starts.
            pending['phase'] = 'handoff'
            publish_state(statefd, filename, pending)
            os.mkdir('.ssh', 0o700, dir_fd=homefd)
            sshfd = os.open('.ssh', flags, dir_fd=homefd)
            try:
                fd = os.open('authorized_keys', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=sshfd)
                try:
                    with os.fdopen(fd, 'wb', closefd=False) as target:
                        target.write(key.rstrip(b'\n') + b'\n')
                        target.flush()
                        os.fchmod(fd, 0o600)
                        os.fchown(fd, uid, gid)
                        os.fsync(fd)
                finally:
                    os.close(fd)
                os.fchmod(sshfd, 0o700)
                os.fchown(sshfd, uid, gid)
                os.fsync(sshfd)
            finally:
                os.close(sshfd)
            os.fsync(homefd)
            # User control starts after publication is durable.
            os.fchmod(homefd, 0o700)
            os.fchown(homefd, uid, gid)
            os.fsync(homefd)
            command('usermod', '-p', password_hash, '-s', '/bin/bash', '--', name)
        finally:
            os.close(homefd)
    finally:
        os.close(directory)


if __name__ == '__main__':
    create(sys.argv[1], sys.stdin.buffer.read())
