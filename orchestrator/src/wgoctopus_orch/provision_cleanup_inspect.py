"""Read-only inspection, not authorization for retirement writes.

ACLs, mount semantics, concurrent root writers, and durable recovery still
need handling before this inspection can support modification.
"""
import hashlib
import json
import os
import pwd
import stat
import sys


def inspect(path, *, max_bytes=None):
    if not path.startswith('/') or any(p in ('', '.', '..') for p in path[1:].split('/')):
        raise ValueError('unsafe authorized_keys path')
    parts = path[1:].split('/')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open('/', flags)
    try:
        for part in parts[:-1]:
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError('authorized_keys ancestor is not root controlled')
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        info = os.fstat(directory)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('authorized_keys directory is not root controlled')
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or info.st_mode & 0o022):
                raise ValueError('authorized_keys is not a root-controlled regular file')
            with os.fdopen(fd, 'rb', closefd=False) as source:
                digest = hashlib.sha256()
                total = 0
                while True:
                    block = source.read(65536 if max_bytes is None else min(65536, max_bytes + 1 - total))
                    if not block:
                        break
                    total += len(block)
                    if max_bytes is not None and total > max_bytes:
                        raise ValueError('authorized_keys too large')
                    digest.update(block)
                digest = digest.hexdigest()
            return {'path': path, 'device': info.st_dev, 'inode': info.st_ino,
                    'size': info.st_size, 'sha256': digest}
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def main(user):
    account = pwd.getpwnam(user)
    path = account.pw_dir.rstrip('/') + '/.ssh/authorized_keys'
    print(json.dumps(inspect(path), sort_keys=True))


if __name__ == '__main__':
    main(sys.argv[1])
