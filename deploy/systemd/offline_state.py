"""Fail-closed state observations for the experimental offline transaction.

These helpers do not serialize systemd or authorize a transaction.
"""
import hashlib
import os
import stat

from update_lock import LOCK, MARKER

MAX_STATE_BYTES = 16 << 20


def read_bytes(sfd, pending=False):
    """Read bounded exact bytes or None; caller must serialize writers."""
    allowed = {LOCK, 'state.json'}
    if pending:
        allowed.add(MARKER)
    scan_fd = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=sfd)
    try:
        source = os.fstat(sfd)
        scan = os.fstat(scan_fd)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
                  'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if (not stat.S_ISDIR(source.st_mode) or not stat.S_ISDIR(scan.st_mode)
                or any(getattr(source, field) != getattr(scan, field) for field in fields)):
            raise ValueError('state directory identity or metadata changed')
        with os.scandir(scan_fd) as entries:
            for entry in entries:
                if entry.name not in allowed:
                    raise ValueError('unexpected state directory entries')
    finally:
        os.close(scan_fd)
    try:
        fd = os.open('state.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=sfd)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0
                or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1
                or st.st_size < 0 or st.st_size > MAX_STATE_BYTES):
            raise ValueError('unsafe state file')
        chunks = []
        size = 0
        while True:
            data = os.read(fd, 1024 * 1024)
            if not data:
                break
            size += len(data)
            if size > MAX_STATE_BYTES:
                raise ValueError('state file too large')
            chunks.append(data)
        after = os.fstat(fd)
        current = os.stat('state.json', dir_fd=sfd, follow_symlinks=False)
        def identity(value):
            return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
                    value.st_ctime_ns, value.st_mode, value.st_uid, value.st_gid,
                    value.st_nlink)

        if identity(st) != identity(after) or identity(after) != identity(current) or size != st.st_size:
            raise ValueError('state changed while reading')
        return b''.join(chunks)
    finally:
        os.close(fd)


def snapshot(sfd, pending=False):
    """Hash the state only when the directory contains no unknown entries."""
    data = read_bytes(sfd, pending=pending)
    return {'present': data is not None,
            'sha256': hashlib.sha256(data).hexdigest() if data is not None else None}
