"""Generation state operations under the supervisor's exclusive writer fence.

Only the existing state.json layout is supported. Callers must hold the shared
lock and keep writers stopped during prepare and quiescent during sync.
"""
import ctypes
import os
import secrets

import durable_state
import offline_state
import transaction_supervisor
import update_lock


class GenerationAdapter:
    def __init__(self, directory, checker):
        if not callable(checker):
            raise ValueError('checker required')
        self.directory = directory
        self.checker = checker

    def _parent(self):
        fd = update_lock.open_directory(self.directory)
        try:
            update_lock.verify(fd, directory=True)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def prepare(self, previous, candidate):
        transaction_supervisor.trial(previous, candidate)
        durable_state._name(candidate['state'])
        parent = self._parent()
        temp = None
        fd = None
        try:
            durable_state._require_no_orphan_temps(parent)
            source = durable_state._open_generation(parent, previous['state'])
            try:
                data = offline_state.read_bytes(source)
                if self.checker(previous['release'], data) is not None:
                    raise ValueError('invalid checker result')
            finally:
                os.close(source)
            temp = 'tmp_' + secrets.token_hex(16)
            os.mkdir(temp, 0o700, dir_fd=parent)
            fd = os.open(temp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            os.fchmod(fd, 0o700)
            if data is not None:
                durable_state._write(fd, 'state.json', data)
            os.fsync(fd)
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.renameat2(parent, os.fsencode(temp), parent, os.fsencode(candidate['state']), 1) != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
            try:
                os.fsync(parent)
            except OSError as exc:
                raise durable_state.PublicationUncertainError(exc.errno, 'published but directory fsync failed', candidate['state']) from exc
        finally:
            if fd is not None:
                os.close(fd)
            # Preserve incomplete generations for investigation; never delete data.
            os.close(parent)

    def sync(self, generation):
        transaction_supervisor._generation(generation)
        parent = self._parent()
        try:
            fd = durable_state._open_generation(parent, generation['state'])
            try:
                data = offline_state.read_bytes(fd)
                if data is not None:
                    state = os.open('state.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try:
                        os.fsync(state)
                    finally:
                        os.close(state)
                os.fsync(fd)
                os.fsync(parent)
            finally:
                os.close(fd)
        finally:
            os.close(parent)
