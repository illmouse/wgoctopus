"""Validate state using an independently trusted, opened executable.

The caller must establish provenance and exclude writers throughout the update.
This helper alone does not authorize snapshot publication or restore.
"""
import hashlib
import os
import re
import stat
import subprocess
import tempfile


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            st.st_uid, st.st_gid, st.st_mode, st.st_nlink)


def _digest(fd):
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0
            or stat.S_IMODE(st.st_mode) != 0o755 or st.st_nlink != 1
            or st.st_size > 256 << 20):
        raise ValueError('unsafe trusted executable')
    h = hashlib.sha256()
    offset = 0
    while offset < st.st_size:
        chunk = os.pread(fd, min(1048576, st.st_size - offset), offset)
        if not chunk:
            raise ValueError('executable truncated')
        h.update(chunk)
        offset += len(chunk)
    if _identity(st) != _identity(os.fstat(fd)):
        raise ValueError('executable changed')
    return _identity(st), h.hexdigest()


def validate(executable_fd, expected_sha256, data, *, timeout=10, contract_identity=None):
    """Check exact state bytes against an independently trusted digest."""
    if not isinstance(expected_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', expected_sha256):
        raise ValueError('invalid executable digest')
    if data is not None and (not isinstance(data, bytes) or len(data) > 16 << 20):
        raise ValueError('invalid state bytes')
    _, digest = _digest(executable_fd)
    if digest != expected_sha256:
        raise ValueError('executable digest mismatch')
    if not isinstance(contract_identity, str) or not contract_identity:
        raise ValueError('trusted contract identity required')
    if contract_identity != 'wgoctopus-check-state-v1':
        raise RuntimeError('unsupported trusted contract identity')
    with tempfile.TemporaryDirectory(prefix='wgoctopus-check-', dir='/dev/shm') as workspace:
        if data is not None:
            path = os.path.join(workspace, 'state.json')
            with open(path, 'xb') as state:
                os.chmod(path, 0o600)
                state.write(data)
        executable = f'/proc/self/fd/{executable_fd}'
        result = subprocess.run(
            [executable, '--check-state', '--state-dir=' + workspace],
            executable=executable, pass_fds=(executable_fd,),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, check=False)
        expected = (b'state: absent\n' if data is None else
                    b'state: valid sha256:' + hashlib.sha256(data).hexdigest().encode('ascii') + b'\n')
        if result.returncode != 0 or result.stdout != expected:
            raise ValueError('release rejected state or returned unexpected output')
        _, after = _digest(executable_fd)
        if after != expected_sha256:
            raise ValueError('executable changed during state check')
