"""Unwired Linux subprocess primitive; caller must authenticate its contract.

The workspace must be private, exclusively managed, and remain mounted. This is
not a sandbox against root, hostile children, or processes that escape the group.
A nonempty workspace is never cleaned automatically after a crash. The deadline
is best effort: filesystem calls, process creation and final reaping can block
in the kernel. External reaping makes numeric group signals unsafe; children
may continue after return. Tmpfs
may be swapped to disk; it does not guarantee memory-only secret storage.
"""
import ctypes
import fcntl
import hashlib
import math
import os
import selectors

import stat
import subprocess
import time

_TMPFS_MAGIC = 0x01021994


def _tmpfs(fd):
    # statfs writes a platform-specific structure; reserve more than its size.
    buf = ctypes.create_string_buffer(512)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.fstatfs(fd, ctypes.byref(buf)) != 0:
        raise OSError(ctypes.get_errno(), 'fstatfs failed')
    return ctypes.c_long.from_buffer(buf).value == _TMPFS_MAGIC


def run(executable_fd, data, workspace, arguments, *, timeout, output_limit):
    """Run a test-only checker with {state} replaced by the private directory.

    No successful result is possible without proven descendant fencing. None means
    absent. The caller must authenticate the executable and exclude inode writes.
    This primitive does not authorize production use.
    """
    if ((data is not None and (not isinstance(data, bytes) or len(data) > 16 << 20)) or
            not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0 or
            not isinstance(output_limit, int) or output_limit <= 0 or output_limit > 16 << 20 or
            not isinstance(arguments, (tuple, list)) or
            not all(isinstance(a, str) for a in arguments) or
            sum(a.count('{state}') for a in arguments) != 1):
        raise ValueError('invalid runner parameters')
    deadline = time.monotonic() + timeout
    dfd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    lockfd = None
    created = False
    proc = None
    launched = False
    try:
        st = os.fstat(dfd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700 or not _tmpfs(dfd):
            raise ValueError('workspace must be private tmpfs')
        lockfd = os.open('.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        lockstat = os.fstat(lockfd)
        if (not stat.S_ISREG(lockstat.st_mode) or lockstat.st_uid != os.geteuid() or
                stat.S_IMODE(lockstat.st_mode) != 0o600 or lockstat.st_nlink != 1):
            raise ValueError('unsafe workspace lock')
        fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if set(os.listdir(dfd)) != {'.lock'}:
            raise RuntimeError('workspace contains residue')
        if data is not None:
            fd = os.open('state.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            created = True
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
        path = f'/proc/self/fd/{dfd}/.'
        argv = [f'/proc/self/fd/{executable_fd}'] + [a.replace('{state}', path) for a in arguments]
        if time.monotonic() >= deadline:
            raise TimeoutError('runner deadline exceeded')
        # Quarantine before launch, including when state is absent.
        marker = os.open('.unfenced', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
        launched = True
        os.close(marker)
        proc = subprocess.Popen(argv, executable=argv[0], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                pass_fds=(executable_fd, dfd), start_new_session=True,
                                close_fds=True)
        stdout = bytearray()
        sizes = {proc.stdout: 0, proc.stderr: 0}
        with selectors.DefaultSelector() as selector:
            for stream in sizes:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('runner deadline exceeded')
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    sizes[key.fileobj] += len(chunk)
                    if sizes[key.fileobj] > output_limit:
                        raise RuntimeError('runner output limit exceeded')
                    if key.fileobj is proc.stdout:
                        stdout.extend(chunk)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('runner deadline exceeded')
            # Observation does not prevent an external reaper from winning.
            while True:
                info = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if info is not None:
                    status = info.si_status if info.si_code == os.CLD_EXITED else -info.si_status
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('runner deadline exceeded')
                time.sleep(min(0.01, remaining))
        if set(os.listdir(dfd)) != ({'.lock', '.unfenced', 'state.json'} if created else {'.lock', '.unfenced'}):
            raise RuntimeError('workspace contains residue')
        expected = (b'state: absent\n' if data is None else
                    b'state: valid sha256:' + hashlib.sha256(data).hexdigest().encode('ascii') + b'\n')
        if status != 0 or stdout != expected:
            raise RuntimeError('checker rejected state or returned unexpected output')
        raise RuntimeError('descendant fencing unproven; workspace quarantined')
    finally:
        try:
            if proc is not None:
                # External reaping can recycle the PID at any time. Do not
                # signal it, or wait indefinitely for a running child.
                proc.stdout.close()
                proc.stderr.close()
        finally:
            try:
                if created and not launched:
                    os.unlink('state.json', dir_fd=dfd)
            finally:
                if lockfd is not None:
                    os.close(lockfd)
                os.close(dfd)
