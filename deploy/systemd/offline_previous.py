"""Experimental no-clobber binary snapshot, not an update entry point.

The caller must validate directories and serialize all writers for the entire
transaction. This helper alone does not establish that the agent is offline.
"""
import hashlib
import os
import secrets
import stat

from offline_marker import _digest


def save(source_fd, directory_fd, name, trusted_digest):
    """Copy and verify a regular source before atomically publishing it.

    Errors after link may leave the destination published; never retry blindly.
    The source descriptor must be independently opened and trusted by the caller.
    """
    _digest(trusted_digest)
    if not name or name in ('.', '..') or '/' in name:
        raise ValueError('invalid target name')
    before = os.fstat(source_fd)
    if not stat.S_ISREG(before.st_mode):
        raise ValueError('source is not a regular file')
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    temp = '.offline-previous-' + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory_fd)
    try:
        try:
            digest = hashlib.sha256()
            offset = 0
            while True:
                chunk = os.pread(source_fd, 1024 * 1024, offset)
                if not chunk:
                    break
                offset += len(chunk)
                digest.update(chunk)
                view = memoryview(chunk)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError('short write')
                    view = view[written:]
            if identity(before) != identity(os.fstat(source_fd)) or offset != before.st_size:
                raise ValueError('source changed while copying')
            if digest.hexdigest() != trusted_digest:
                raise ValueError('source differs from trusted digest')
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o755)
            saved = os.fstat(fd)
            if (not stat.S_ISREG(saved.st_mode) or saved.st_uid != 0 or saved.st_gid != 0
                    or stat.S_IMODE(saved.st_mode) != 0o755):
                raise ValueError("unsafe snapshot ownership or mode")
            os.fsync(fd)
        finally:
            os.close(fd)
        os.link(temp, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd, follow_symlinks=False)
        os.fsync(directory_fd)
    finally:
        os.unlink(temp, dir_fd=directory_fd)
        os.fsync(directory_fd)
