import os
import stat
import tempfile
import rollback_state
from update_lock import MARKER

STATE_DIRECTORY = '/var/lib/wgoctopus'
DESTINATION = '/usr/local/bin/wgoctopus-agent'

def regular(fd):
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise ValueError('expected a regular file')


def copy(source, target, digest=None):
    while True:
        chunk = os.read(source, 1024 * 1024)
        if not chunk:
            break
        if digest is not None:
            digest.update(chunk)
        view = memoryview(chunk)
        while view:
            n = os.write(target, view)
            if not n:
                raise OSError('short write')
            view = view[n:]


def rollback(destination, state, session):
    if destination != DESTINATION or state != STATE_DIRECTORY:
        raise ValueError('destination and state directory must match the service')
    destdir, name = os.path.split(destination)
    sfd, lockfd = session
    dfd = None
    temp = None
    marker_temp = None
    try:
        dfd = os.open(destdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        previous = os.open(name + '.previous', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        try:
            regular(previous)
            st = os.fstat(previous)
            if st.st_uid != 0 or st.st_gid != 0 or stat.S_IMODE(st.st_mode) != 0o755:
                raise ValueError('unsafe previous binary')
            tfd, temp = tempfile.mkstemp(prefix='.wgoctopus-rollback-', dir=destdir)
            try:
                copy(previous, tfd)
                os.fchown(tfd, 0, 0)
                os.fchmod(tfd, 0o755)
                os.fsync(tfd)
            finally:
                os.close(tfd)
        finally:
            os.close(previous)

        snapshot = rollback_state.load(sfd)
        # Block startup before restoring state or the binary.
        mfd, marker_temp = tempfile.mkstemp(prefix='.wgoctopus-pending-', dir=state)
        try:
            data = b'rollback in progress\n'
            while data:
                n = os.write(mfd, data)
                if not n:
                    raise OSError('short marker write')
                data = data[n:]
            os.fsync(mfd)
        finally:
            os.close(mfd)
        os.replace(marker_temp, MARKER, dst_dir_fd=sfd)
        marker_temp = None
        os.fsync(sfd)
        rollback_state.restore(sfd, state, snapshot)
        os.replace(temp, name, dst_dir_fd=dfd)
        temp = None
        os.fsync(dfd)
        os.unlink(MARKER, dir_fd=sfd)
        os.fsync(sfd)
    finally:
        try:
            for path, directory_fd in ((marker_temp, sfd), (temp, dfd)):
                if path is not None:
                    try:
                        os.unlink(path)
                    except FileNotFoundError:
                        pass
                    finally:
                        os.fsync(directory_fd)
        finally:
            if dfd is not None:
                os.close(dfd)
