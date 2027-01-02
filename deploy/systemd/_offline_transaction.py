"""Experimental internal A/B transaction; not connected to any command.

The caller MUST exclusively serialize all filesystem writers, agent starts and
all systemd configuration/reload/start operations for the entire call. The
advisory update lock and repeated observations do not provide this guarantee.
Directory descriptors and the two independently obtained digests must be trusted.
Any failure requires inspection; published files may survive a reported error.
No marker is cleared and no automatic recovery is attempted.
"""
import hashlib
import os
import secrets
import stat

import offline_marker
import offline_previous
import offline_state
import stopped_guard
import update_lock


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _check_binary(dfd, name, digest, *, installed=False):
    offline_marker._digest(digest)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('binary is not regular')
        if installed and (before.st_uid != 0 or before.st_gid != 0
                          or stat.S_IMODE(before.st_mode) != 0o755):
            raise ValueError("unsafe snapshot ownership or mode")
        h = hashlib.sha256()
        offset = 0
        while True:
            data = os.pread(fd, 1024 * 1024, offset)
            if not data:
                break
            offset += len(data)
            h.update(data)
        after = os.fstat(fd)
        current = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if (_identity(before) != _identity(after) or _identity(after) != _identity(current)
                or offset != before.st_size or h.hexdigest() != digest):
            raise ValueError('binary changed or digest mismatch')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _stage(sfd, dfd, current, previous, candidate_fd, trusted_a, trusted_b):
    """Stage B over A, keeping a durable pending marker and A snapshot.

    Caller holds the update lock and guarantees external serialization as above.
    Names are single components in a trusted directory. No retries on failure.
    """
    raise RuntimeError('staging disabled: trusted validation and fencing unavailable')

    for name in (current, previous):
        if not isinstance(name, str) or not name or name in ('.', '..') or '/' in name:
            raise ValueError('invalid binary name')
    if current == previous:
        raise ValueError('binary names must differ')
    offline_marker._digest(trusted_a)
    offline_marker._digest(trusted_b)
    update_lock.verify(sfd, directory=True)
    stopped_guard.require_stopped()
    update_lock.require_no_marker(sfd)
    state = offline_state.snapshot(sfd)
    a_fd = _check_binary(dfd, current, trusted_a)
    temp = '.offline-candidate-' + secrets.token_hex(16)
    try:
        offline_previous.save(a_fd, dfd, previous, trusted_a)
        offline_previous.save(candidate_fd, dfd, temp, trusted_b)
        # Recheck all observations immediately before committing the marker.
        stopped_guard.require_stopped()
        update_lock.require_no_marker(sfd)
        if offline_state.snapshot(sfd) != state:
            raise ValueError('state changed')
        check = _check_binary(dfd, current, trusted_a)
        os.close(check)
        marker = {'version': 1, 'a': trusted_a, 'b': trusted_b, 'state': state}
        offline_marker.publish_bytes(sfd, update_lock.MARKER, offline_marker.encode(marker))
        stopped_guard.require_stopped()
        offline_marker.verify_recovery(sfd, trusted_a, trusted_b)
        check = _check_binary(dfd, current, trusted_a)
        os.close(check)
        check = _check_binary(dfd, previous, trusted_a, installed=True)
        os.close(check)
        check = _check_binary(dfd, temp, trusted_b, installed=True)
        os.close(check)
        os.replace(temp, current, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    finally:
        os.close(a_fd)
        # Retain candidate on failure for inspection, including ambiguous fsync.


def _restore_previous(sfd, dfd, current, previous, trusted_a, trusted_b, expected_current):
    """Fail closed until trusted old-release validation binds the exact state."""
    raise RuntimeError('restore disabled: trusted old-release state validation unavailable')
