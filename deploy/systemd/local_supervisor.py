"""Local, unwired supervisor primitives; not a production fencing boundary."""
import fcntl
import os
import signal
import secrets
import select
import socket
import stat
import subprocess
import threading
import time


class StableLock:
    """Exclusive flock in a pre-existing, private, non-generation directory.

    The directory and all ancestors must not be renamed or modified by other
    actors, and the lock file must never be unlinked. On exceptional exit the
    descriptor intentionally remains open for the lifetime of this process.
    Forked children inherit the lock and can prolong it after owner death.
    They must not use this object and must promptly exec or exit. A separate
    fence is always required; owner death does not prove writers are gone.
    """
    def __init__(self, directory, *, update_lock_session=False):
        self.update_lock_session = update_lock_session
        self.directory = os.fspath(directory)
        self.fd = None
        self.owner = os.getpid()
        self.session = 0
        self._session_guard = threading.Lock()
        self._writer_epoch = 0

    def __enter__(self):
        if os.getpid() != self.owner:
            raise RuntimeError('lock object cannot be used after fork')
        with self._session_guard:
            return self._enter_guarded()

    def _enter_guarded(self):
        if os.getpid() != self.owner:
            raise RuntimeError('lock object cannot be used after fork')
        if self.fd is not None:
            raise RuntimeError('lock already held or poisoned')
        if self.update_lock_session:
            import update_lock
            dfd, fd = update_lock.acquire(self.directory)
            try:
                try:
                    update_lock.require_no_marker(dfd)
                finally:
                    os.close(dfd)
            except BaseException:
                os.close(fd)
                raise
            self.fd = fd
            self.session += 1
            return self
        dfd = os.open(self.directory.rstrip('/') or '/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            d = os.fstat(dfd)
            if d.st_uid != os.geteuid() or stat.S_IMODE(d.st_mode) != 0o700:
                raise ValueError('unsafe lock directory')
            fd = os.open('supervisor.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                s = os.fstat(fd)
                if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o600:
                    raise ValueError('unsafe lock file')
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                current = os.stat('supervisor.lock', dir_fd=dfd, follow_symlinks=False)
                if (s.st_dev, s.st_ino, s.st_nlink) != (current.st_dev, current.st_ino, current.st_nlink):
                    raise RuntimeError('lock file changed')
                self.fd = fd
                self.session += 1
            except BaseException:
                os.close(fd)
                raise
        finally:
            os.close(dfd)
        return self

    def __exit__(self, typ, value, tb):
        if os.getpid() != self.owner:
            raise RuntimeError('lock object cannot be used after fork')
        with self._session_guard:
            return self._exit_guarded(typ, value, tb)

    def _exit_guarded(self, typ, value, tb):
        if os.getpid() != self.owner:
            raise RuntimeError('lock object cannot be used after fork')
        if typ is None:
            os.close(self.fd)
            self.fd = None


class LocalProcesses:
    """Subprocess lifecycle with an independently supplied fencing authority.

    fence.stop_and_verify(timeout) must stop and prove absence of *all* old
    writers, including escaped and orphaned descendants, even after controller
    death. It must raise on uncertainty. A process group is only a best-effort
    signal target and is never that proof. Without a fence all starts fail.
    command(generation) returns argv for a generation. The trial transport
    requires a cooperative gate and an injected durable sync authority. This
    adapter cannot prove those obligations and does not enable updates.
    """
    supports_update = False

    def __init__(self, command, fence=None, timeout=2.0, lock=None, sync_candidate=None):
        self.command = command
        self.sync_candidate = sync_candidate
        self.trial = None
        self.lock = lock
        self.fence = fence
        self.timeout = timeout
        self.child = None
        self._fenced = False
        self._fenced_session = None

    def stop_all(self):
        self._fenced = False
        self._fenced_session = None
        session = None
        if self.lock is not None:
            with self.lock._session_guard:
                if self.lock.fd is None:
                    raise RuntimeError('supervisor lock not held')
                session = self.lock.session
        if self.trial is not None:
            self.trial.close()
            self.trial = None
        child = self.child
        if child is not None:
            # A reaped leader's process group ID can be reused: do not signal it.
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            try:
                child.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                child.wait(timeout=self.timeout)
        if self.fence is None:
            raise RuntimeError('cannot prove writer fencing')
        self.fence.stop_and_verify(self.timeout)
        self.child = None
        if self.lock is not None:
            with self.lock._session_guard:
                if self.lock.fd is None or self.lock.session != session:
                    raise RuntimeError('supervisor lock session changed during fencing')
                self._fenced_session = session
        self._fenced = True

    def start_stable(self, generation):
        if not self._fenced or self.child is not None:
            raise RuntimeError('fencing required before start')
        self._fenced = False
        if self.lock is None:
            self.child = subprocess.Popen(self.command(generation), start_new_session=True, close_fds=True)
        else:
            from _inherited_lock_child import spawn
            import transaction_supervisor
            transaction_supervisor._generation(generation)
            env = dict(os.environ)
            env['WGOCTOPUS_STATE_DIR'] = os.path.join(self.lock.directory, 'generations', generation['state'])
            self.child = spawn(self.lock, self.command(generation), env=env,
                               expected_session=self._fenced_session, start_new_session=True)
        if self.child.poll() is not None:
            raise RuntimeError('stable process exited during start')
        return self.child

    def start_trial(self, generation):
        if not self._fenced or self.child is not None:
            raise RuntimeError('fencing required before start')
        if self.lock is None or not callable(self.sync_candidate):
            raise RuntimeError('shared lock and candidate sync authority required')
        import transaction_supervisor
        from _inherited_lock_child import spawn
        transaction_supervisor._generation(generation)
        parent, child = socket.socketpair()
        nonce = secrets.token_hex(32)
        env = dict(os.environ)
        env['WGOCTOPUS_STATE_DIR'] = os.path.join(self.lock.directory, 'generations', generation['state'])
        self._fenced = False
        try:
            self.child = spawn(self.lock, self.command(generation), env=env,
                               expected_session=self._fenced_session, trial_fd=child.fileno(),
                               trial_nonce=nonce, start_new_session=True)
        except BaseException:
            parent.close()
            raise
        finally:
            child.close()
        self.trial = _TrialHandle(self.child, parent, nonce, generation, self.sync_candidate, self.timeout)
        return self.trial


class _TrialHandle:
    """trialipc frames are ASCII lines, at most 256 bytes including newline.

    Child sends READY <pid> <nonce>, then QUIESCED and OPENED; supervisor
    sends QUIESCE and, after durable publication, COMMIT. EOF stops the child.
    The coordinator owns ordering and the sync callback owns durability.
    """
    def __init__(self, process, conn, nonce, generation, sync, timeout):
        self.process, self.conn, self.nonce = process, conn, nonce
        self.generation, self.sync = generation, sync
        self.timeout = timeout
        self.conn.settimeout(timeout)

    def _receive(self, expected):
        frame = bytearray()
        deadline = time.monotonic() + self.timeout
        while len(frame) < 256:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError()
            self.conn.settimeout(remaining)
            b = self.conn.recv(1)
            if not b:
                raise RuntimeError('trial IPC closed')
            frame += b
            if b == b'\n':
                if bytes(frame) != expected.encode('ascii') + b'\n':
                    raise RuntimeError('unexpected trial IPC frame')
                return
        raise RuntimeError('trial IPC frame too large')

    def _send(self, frame):
        self.conn.settimeout(self.timeout)
        self.conn.sendall(frame.encode('ascii') + b'\n')

    def check_ready(self):
        self._receive(f'READY {self.process.pid} {self.nonce}')
        self.validate_for_commit()

    def sync_candidate_state(self):
        self._send('QUIESCE')
        self._receive('QUIESCED')
        self.sync(self.generation)

    def validate_for_commit(self):
        if self.process.poll() is not None or select.select([self.conn], [], [], 0)[0]:
            raise RuntimeError('trial exited or sent unexpected data')

    def allow_mutations(self):
        self.validate_for_commit()
        self._send('COMMIT')
        self._receive('OPENED')

    def close(self):
        self.conn.close()
