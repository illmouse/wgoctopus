"""Durable independent backup of the pre-trial state."""
import hashlib
import json
import os
import re
import stat
import tempfile

import durable_state
import offline_state
import update_lock

NAME = 'rollback_snapshot'


def create(sfd):
    data = offline_state.read_bytes(sfd)
    durable_state._publish(sfd, NAME, data)


def load(sfd):
    fd = durable_state._open_generation(sfd, NAME)
    try:
        entries = set(os.listdir(fd))
        if entries not in ({'manifest.json'}, {'manifest.json', 'state.json'}):
            raise ValueError('invalid rollback snapshot contents')
        manifest = json.loads(durable_state._read(fd, 'manifest.json', 1024))
        if not isinstance(manifest, dict) or set(manifest) != {'version', 'sha256'} or type(manifest['version']) is not int or manifest['version'] != 1:
            raise ValueError('invalid rollback snapshot manifest')
        digest = manifest['sha256']
        if digest is None and entries == {'manifest.json'}:
            return None
        if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest) or 'state.json' not in entries:
            raise ValueError('invalid rollback snapshot digest')
        data = durable_state._read(fd, 'state.json', offline_state.MAX_STATE_BYTES)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('rollback snapshot corrupted')
        return data
    finally:
        os.close(fd)


def restore(sfd, state, data):
    allowed = {update_lock.LOCK, update_lock.MARKER, NAME, 'state.json'}
    if set(os.listdir(sfd)) - allowed:
        raise ValueError('unexpected state directory entries')
    try:
        st = os.stat('state.json', dir_fd=sfd, follow_symlinks=False)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0
                or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
            raise ValueError('unsafe current state')
    except FileNotFoundError:
        pass
    if data is None:
        try:
            os.unlink('state.json', dir_fd=sfd)
        except FileNotFoundError:
            pass
        os.fsync(sfd)
        return
    fd, path = tempfile.mkstemp(prefix='.wgoctopus-restore-', dir=state)
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError('short state write')
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(path, 'state.json', dst_dir_fd=sfd)
        path = None
        os.fsync(sfd)
    finally:
        if path is not None:
            os.unlink(path)
            os.fsync(sfd)
