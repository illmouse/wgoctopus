"""Unwired writer lifecycle prototype; no real systemd backend is supplied.

The trusted backend must guarantee exclusive authority over a dedicated unit
and its non-delegated cgroup subtree, including after supervisor death. Every
cooperating writer must be started inside it before executing; no external
start, restart, activation, migration or reconfiguration may occur. Supervisor
and lock are outside the subtree. Privileged uncooperative actors are excluded.

assert_control(timeout) returns True only if all guarantees still hold.
stop(timeout) completes the stop job and cancels pending start/restart jobs.
inspect(timeout) returns a coherent observation of unit state, outstanding job
and recursive cgroup.events populated; it raises on missing or ambiguous
evidence. start(generation, timeout) starts within the same subtree before
execution and waits for the job. All calls are bounded. The backend must raise
on uncertainty, including manager restart or a changed cgroup identity.
The session guard serializes calls sharing one StableLock object. Backend
authority must remain continuously valid, not merely at check time. Direct fd
manipulation and uncooperative actors are outside the guard. No actual systemd
environment has been checked by this prototype.
"""
import math
import os
import stat

from local_supervisor import StableLock


class SystemdWriters:
    supports_update = False

    def __init__(self, lock, backend, timeout=2.0):
        if type(lock) is not StableLock:
            raise TypeError('a StableLock is required')
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('invalid timeout')
        self.lock, self.backend, self.timeout = lock, backend, timeout
        self._fence = None

    def _lock_token(self):
        lock = self.lock
        if lock.owner != os.getpid() or lock.fd is None:
            raise RuntimeError('supervisor lock not held by this process')
        fd = lock.fd
        st = os.fstat(fd)
        if lock.update_lock_session:
            import update_lock
            dfd = update_lock.open_directory(lock.directory)
            try:
                update_lock.verify(dfd, directory=True)
                update_lock.verify(fd)
                update_lock.verify_identity(dfd, fd)
            finally:
                os.close(dfd)
            name = update_lock.LOCK
        else:
            name = "supervisor.lock"
        current = os.stat(os.path.join(lock.directory, name), follow_symlinks=False)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or
                st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600 or
                (st.st_dev, st.st_ino) != (current.st_dev, current.st_ino)):
            raise RuntimeError('supervisor lock identity changed')
        with open('/proc/self/fdinfo/%d' % fd, encoding='ascii') as info:
            locks = [line.strip() for line in info if line.startswith('lock:')]
        if len(locks) != 1 or ' FLOCK  ADVISORY  WRITE ' not in locks[0]:
            raise RuntimeError('exclusive supervisor lock cannot be verified')
        return lock.session, fd, st.st_dev, st.st_ino, locks[0]

    def _check(self, expected=None):
        token = self._lock_token()
        if expected is not None and token != expected:
            raise RuntimeError('supervisor lock session changed')
        if self.backend.assert_control(self.timeout) is not True:
            raise RuntimeError('exclusive writer control not proven')
        if self._lock_token() != token:
            raise RuntimeError('supervisor lock session changed')
        return token

    def _empty(self):
        state = self.backend.inspect(self.timeout)
        if (type(state) is not dict or set(state) != {'active_state', 'job', 'populated'} or
                state['active_state'] not in ('inactive', 'failed') or
                state['job'] is not None or state['populated'] is not False):
            raise RuntimeError('unit or cgroup not proven stopped and empty')

    def stop_all(self):
        if os.getpid() != self.lock.owner:
            raise RuntimeError('lock object cannot be used after fork')
        with self.lock._session_guard:
            return self._stop_all_guarded()

    def _stop_all_guarded(self):
        self.lock._writer_epoch += 1
        self._fence = None
        token = self._check()
        self.backend.stop(self.timeout)
        self._check(token)
        self._empty()
        self._check(token)
        self._fence = (token, self.lock._writer_epoch)

    def start_stable(self, generation):
        if os.getpid() != self.lock.owner:
            raise RuntimeError('lock object cannot be used after fork')
        with self.lock._session_guard:
            return self._start_stable_guarded(generation)

    def _start_stable_guarded(self, generation):
        fence, self._fence = self._fence, None
        self.lock._writer_epoch += 1
        if fence is None or fence[1] != self.lock._writer_epoch - 1:
            raise RuntimeError('fencing required before start')
        token = fence[0]
        self._check(token)
        self._empty()
        self._check(token)
        result = self.backend.start(generation, self.timeout)
        self._check(token)
        state = self.backend.inspect(self.timeout)
        if (type(state) is not dict or set(state) != {'active_state', 'job', 'populated'} or
                state['active_state'] != 'active' or state['job'] is not None or
                state['populated'] is not True):
            raise RuntimeError('writer start not proven active')
        self._check(token)
        return result

    def start_trial(self, generation):
        raise RuntimeError('trial gate and quiescence are not implemented')
