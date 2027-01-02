"""Shared persistent, non-inheritable update lock."""
import fcntl
import os
import stat

LOCK = '.wgoctopus-agent.update.lock'
MARKER = '.wgoctopus-agent.pending'


def verify(fd, directory=False, new=False):
    st = os.fstat(fd)
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid != 0 or st.st_gid != 0 or (not new and stat.S_IMODE(st.st_mode) != (0o700 if directory else 0o600)):
        raise ValueError('unsafe update lock or state directory')


def open_directory(path):
    # Ancestors must be trusted; trailing slashes bypass O_NOFOLLOW.
    path = os.fsdecode(path)
    if not path:
        raise ValueError('empty directory path')
    path = path.rstrip('/') or '/'
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def verify_identity(sfd, fd):
    opened = os.fstat(fd)
    named = os.stat(LOCK, dir_fd=sfd, follow_symlinks=False)
    if (opened.st_nlink != 1 or named.st_nlink != 1 or
            (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)):
        raise ValueError('update lock identity changed or has multiple links')


def acquire(state):
    sfd = open_directory(state)
    try:
        verify(sfd, directory=True)
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        try:
            fd = os.open(LOCK, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=sfd)
            created = True
        except FileExistsError:
            fd = os.open(LOCK, flags, dir_fd=sfd)
            created = False
        try:
            if created:
                verify(fd, new=True)
            else:
                verify(fd)
            verify_identity(sfd, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if created:
                os.fchmod(fd, 0o600)
            verify(fd)
            verify_identity(sfd, fd)
            return sfd, fd
        except BaseException:
            os.close(fd)
            raise
    except BaseException:
        os.close(sfd)
        raise


def require_no_marker(sfd):
    try:
        os.stat(MARKER, dir_fd=sfd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ValueError('unfinished update exists')
