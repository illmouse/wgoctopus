"""Serialize updater sessions and stop the service before taking its runtime lock.

The running agent owns the runtime lock, so it must be stopped before that
lock can be acquired. The separate updater lock serializes cooperating CLIs
across this transition. All state changes must happen inside the context.
"""
import contextlib
import fcntl
import os
import stat
import subprocess

import stopped_guard
import update_lock


@contextlib.contextmanager
def stopped_session(state, systemctl='/usr/bin/systemctl', timeout=60):
    directory = update_lock.open_directory(state)
    serial = None
    runtime_directory = None
    runtime = None
    try:
        update_lock.verify(directory, directory=True)
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        serial = os.open('.wgoctopus-agent.updater.lock', flags, 0o600, dir_fd=directory)
        update_lock.verify(serial)
        opened = os.fstat(serial)
        named = os.stat('.wgoctopus-agent.updater.lock', dir_fd=directory, follow_symlinks=False)
        if (not stat.S_ISREG(named.st_mode) or opened.st_nlink != 1 or named.st_nlink != 1
                or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)):
            raise ValueError('updater lock identity changed')
        fcntl.flock(serial, fcntl.LOCK_EX | fcntl.LOCK_NB)
        subprocess.run([systemctl, 'stop', stopped_guard.UNIT], check=True,
                       timeout=timeout, stdin=subprocess.DEVNULL,
                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        runtime_directory, runtime = update_lock.acquire(state)
        stopped_guard.require_stopped(systemctl=systemctl)
        yield runtime_directory, runtime
    finally:
        if runtime is not None:
            os.close(runtime)
        if runtime_directory is not None:
            os.close(runtime_directory)
        if serial is not None:
            os.close(serial)
        os.close(directory)
