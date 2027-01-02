"""Unwired transaction coordinator; adapters must enforce the contracts below.

Not a deployment entry point. Supervisor.run holds the shared exclusive lock
through recovery, the session and shutdown. The
process adapter must prove all writers and descendants have stopped before
returning from stop_all. A trial must start mutation-closed and stay closed
until its own allow_mutations is called. No current production adapter exists.
"""
import json
import os
import re
import secrets
import stat
import sys
import threading


_NAME = re.compile(r'[A-Za-z0-9_-]{1,80}\Z')
_DIGEST = re.compile(r'[0-9a-f]{64}\Z')


def _generation(value):
    if not isinstance(value, dict) or set(value) != {'release', 'state'}:
        raise ValueError('invalid generation')
    if not isinstance(value['release'], str) or not _DIGEST.fullmatch(value['release']):
        raise ValueError('invalid release digest')
    if not isinstance(value['state'], str) or not _NAME.fullmatch(value['state']):
        raise ValueError('invalid state generation')
    return value


def _validate(value):
    if not isinstance(value, dict) or type(value.get('version')) is not int or value['version'] != 1:
        raise ValueError('invalid manifest version')
    if value.get('phase') == 'stable' and set(value) == {'version', 'phase', 'current'}:
        _generation(value['current'])
    elif value.get('phase') == 'trial' and set(value) == {'version', 'phase', 'previous', 'candidate'}:
        _generation(value['previous'])
        _generation(value['candidate'])
        if value['previous']['state'] == value['candidate']['state']:
            raise ValueError('trial must use independent state')
    else:
        raise ValueError('invalid manifest phase or fields')
    return value


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate manifest key')
        result[key] = value
    return result


def stable(generation):
    return _validate({'version': 1, 'phase': 'stable', 'current': generation})


def trial(previous, candidate):
    return _validate({'version': 1, 'phase': 'trial', 'previous': previous, 'candidate': candidate})


class ManifestStore:
    """Atomic manifest on an already trusted, exclusively managed directory."""
    def __init__(self, directory):
        self.directory = directory

    def read(self):
        dfd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fd = os.open('manifest.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > 4096 or st.st_nlink != 1:
                    raise ValueError('unsafe manifest')
                data = b''
                while len(data) <= 4096:
                    chunk = os.read(fd, 4097 - len(data))
                    if not chunk:
                        break
                    data += chunk
                if len(data) > 4096:
                    raise ValueError('manifest too large')
                return _validate(json.loads(data, object_pairs_hook=_pairs))
            finally:
                os.close(fd)
        finally:
            os.close(dfd)

    def write(self, value):
        data = (json.dumps(_validate(value), sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
        dfd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        name = '.manifest-' + secrets.token_hex(16)
        fd = None
        renamed = False
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError('short manifest write')
                view = view[n:]
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(name, 'manifest.json', src_dir_fd=dfd, dst_dir_fd=dfd)
            renamed = True
            os.fsync(dfd)
        finally:
            if fd is not None:
                os.close(fd)
            if not renamed:
                try:
                    os.unlink(name, dir_fd=dfd)
                except FileNotFoundError:
                    pass
            os.close(dfd)


class UnsupportedUpdate(RuntimeError):
    pass


class _Coordinator:
    """Coordinator with injected, synchronous lifecycle and snapshot adapters.

    prepare(previous, candidate) validates releases and publishes an independent
    durable candidate state, only after stop_all. start_trial returns a handle
    whose check_ready raises on failure. sync_candidate_state must quiesce
    writes and durably sync ALL candidate state, including files, metadata and
    directories, keeping it quiescent until release. validate_for_commit must
    verify that the same trial identity is alive and ready after that sync.
    allow_mutations must target that identity and fail closed if it is gone or
    replaced. These are adapter obligations, not proofs by this coordinator.
    The process can die after validation or during publication: stable remains
    authoritative and recovery starts candidate. Continuous liveness is not
    guaranteed. stop_all must discover and stop survivors after supervisor
    death and raise unless absence of all old writers is proved.
    start_stable starts and checks the named generation. On ANY error
    caller must terminate supervision and retain the lock until processes stop;
    especially, a manifest write error can mean its rename already occurred.
    No cleanup of generations is done here.
    """
    def __init__(self, store, processes, prepare, validate_recovery=None):
        self.store, self.processes, self.prepare = store, processes, prepare
        self.validate_recovery = validate_recovery

    def _require_validation(self):
        if not callable(self.validate_recovery):
            raise RuntimeError('trusted validation authority required')

    def recover(self):
        self._require_validation()
        self.processes.stop_all()
        record = self.store.read()
        if record['phase'] == 'trial':
            current = record['previous']
        else:
            current = record['current']
        self.validate_recovery(current)
        # Re-publish even stable: a previous directory fsync may have failed.
        self.store.write(stable(current))
        self.processes.start_stable(current)

    def update(self, candidate):
        if getattr(self.processes, 'supports_update', True) is False:
            raise UnsupportedUpdate('process adapter does not support updates')
        self._require_validation()
        record = self.store.read()
        if record['phase'] != 'stable':
            raise ValueError('recovery required')
        previous = record['current']
        marker = trial(previous, candidate)
        self.processes.stop_all()
        self.prepare(previous, candidate)
        self.store.write(marker)
        try:
            handle = self.processes.start_trial(candidate)
            handle.check_ready()
            handle.sync_candidate_state()
            handle.validate_for_commit()
        except Exception:
            self.processes.stop_all()
            self.validate_recovery(previous)
            self.store.write(stable(previous))
            self.processes.start_stable(previous)
            return False
        # Never roll back on a failed or ambiguous commit publication.
        self.store.write(stable(candidate))
        handle.allow_mutations()
        return True


class _NonSuppressingLock:
    def __init__(self, lock):
        self.lock = lock

    def __enter__(self):
        return self.lock.__enter__()

    def __exit__(self, typ, value, tb):
        self.lock.__exit__(typ, value, tb)
        return False


class Supervisor:
    """Unwired entrypoint; no production fencing or adapter proof exists.

    Lifecycle operations are serialized; the callback runs outside that mutex.
    The external lock must retain its fence on exceptional exit. Uncertain
    outcomes permanently poison the instance; no further stop is attempted.
    Adapters must not wait for another thread calling a lifecycle operation;
    the mutex is held across adapter calls. Callbacks must avoid such cycles.
    Same-thread reentry fails immediately.
    Python privacy cannot prevent bypass through adapters or _Coordinator.
    """
    def __init__(self, lock, store, processes, prepare, validate_recovery=None):
        self._lock = lock
        self._core = _Coordinator(store, processes, prepare, validate_recovery)
        self._lifecycle = threading.RLock()
        self._state = threading.Lock()
        self._running = False
        self._poisoned = False
        self._owner = None

    def _operation(self, operation):
        with self._lifecycle:
            if self._owner == threading.get_ident():
                raise RuntimeError('reentrant lifecycle operation')
            self._owner = threading.get_ident()
            try:
                return operation()
            finally:
                self._owner = None

    def run(self, callback):
        with self._state:
            if self._running or self._poisoned:
                raise RuntimeError('supervisor is running or poisoned')
            self._running = True
        active = False
        try:
            with _NonSuppressingLock(self._lock):
                def recover():
                    try:
                        self._core.recover()
                    except BaseException:
                        self._poisoned = True
                        raise
                def update(candidate):
                    def perform():
                        if not active or self._poisoned:
                            raise RuntimeError('supervision session is closed or poisoned')
                        if getattr(self._core.processes, 'supports_update', True) is False:
                            raise UnsupportedUpdate('process adapter does not support updates')
                        try:
                            return self._core.update(candidate)
                        except BaseException:
                            self._poisoned = True
                            raise
                    return self._operation(perform)

                recovered = False
                try:
                    self._operation(recover)
                    recovered = True
                    active = True
                    result = callback(update)
                finally:
                    active = False
                    pending_error = sys.exc_info()[0] is not None
                    def close():
                        if self._poisoned:
                            if pending_error:
                                return
                            raise RuntimeError('supervisor has an uncertain outcome')
                        try:
                            self._core.processes.stop_all()
                        except BaseException:
                            self._poisoned = True
                            raise
                    if recovered:
                        self._operation(close)
                return result
        except BaseException:
            self._poisoned = True
            raise
        finally:
            with self._state:
                self._running = False
