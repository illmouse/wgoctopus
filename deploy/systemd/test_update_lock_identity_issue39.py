import stat
import fcntl
import os
import select
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import update_lock


class AcquireCleanupMixin:
    def acquire_checked(self, state):
        sfd, fd = update_lock.acquire(state)
        try:
            os.close(fd)
        finally:
            os.close(sfd)


class UpdateLockIdentityTest(AcquireCleanupMixin, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = self.tmp.name
        self.path = os.path.join(self.state, update_lock.LOCK)
        patcher = mock.patch.object(update_lock, 'verify')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_hardlink_rejected(self):
        with open(self.path, 'w'):
            pass
        os.link(self.path, os.path.join(self.state, 'other'))
        with self.assertRaisesRegex(ValueError, 'identity'):
            self.acquire_checked(self.state)

    def test_replacement_during_acquisition_rejected(self):
        real_flock = fcntl.flock

        def replace(fd, operation):
            real_flock(fd, operation)
            os.rename(self.path, self.path + '.old')
            with open(self.path, 'w'):
                pass

        with mock.patch.object(update_lock.fcntl, 'flock', side_effect=replace):
            with self.assertRaisesRegex(ValueError, 'identity'):
                self.acquire_checked(self.state)

    def test_shared_description_survives_parent_close(self):
        sfd, fd = update_lock.acquire(self.state)
        script = 'import sys; print("ready", flush=True); sys.stdin.read(1)'
        child = None
        try:
            child = subprocess.Popen([sys.executable, '-c', script], pass_fds=(fd,),
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            self.assertTrue(select.select([child.stdout], [], [], 5)[0], 'child readiness timed out')
            self.assertEqual(os.read(child.stdout.fileno(), 64), b'ready\n')
            os.close(fd)
            fd = None
            with self.assertRaises(BlockingIOError):
                self.acquire_checked(self.state)
        finally:
            if fd is not None:
                os.close(fd)
            os.close(sfd)
            if child is not None:
                child.stdin.close()
                try:
                    child.wait(timeout=5)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=5)
                    child.stdout.close()
        sfd, fd = update_lock.acquire(self.state)
        os.close(fd)
        os.close(sfd)


class UpdateLockPermissionsTest(AcquireCleanupMixin, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = self.tmp.name
        self.path = os.path.join(self.state, update_lock.LOCK)
        real_fstat = os.fstat

        def root_owned(fd):
            fields = list(real_fstat(fd))
            fields[4:6] = [0, 0]
            return os.stat_result(fields)

        patcher = mock.patch.object(update_lock.os, 'fstat', side_effect=root_owned)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_verify_rejects_bad_metadata(self):
        real_fstat = os.fstat
        for directory in (False, True):
            path = self.state if directory else self.path
            if not directory:
                with open(path, 'w'):
                    pass
            fd = os.open(path, os.O_RDONLY)
            try:
                baseline = list(real_fstat(fd))
                baseline[0] = (stat.S_IFDIR | 0o700) if directory else (stat.S_IFREG | 0o600)
                baseline[4:6] = [0, 0]
                cases = {
                    'uid': (4, 1),
                    'gid': (5, 1),
                    'mode': (0, (stat.S_IFDIR | 0o755) if directory else (stat.S_IFREG | 0o644)),
                    'type': (0, (stat.S_IFREG | 0o700) if directory else (stat.S_IFDIR | 0o600)),
                }
                with mock.patch.object(update_lock.os, 'fstat', return_value=os.stat_result(baseline)):
                    update_lock.verify(fd, directory=directory)
                for name, (index, value) in cases.items():
                    with self.subTest(directory=directory, field=name):
                        fields = baseline.copy()
                        fields[index] = value
                        with mock.patch.object(update_lock.os, 'fstat', return_value=os.stat_result(fields)):
                            with self.assertRaisesRegex(ValueError, 'unsafe update lock or state directory'):
                                update_lock.verify(fd, directory=directory)
            finally:
                os.close(fd)

    def test_restrictive_umask_new_file(self):
        old = os.umask(0o777)
        try:
            sfd, fd = update_lock.acquire(self.state)
        finally:
            os.umask(old)
        try:
            self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        finally:
            os.close(fd)
            os.close(sfd)

    def test_existing_unsafe_mode_not_repaired(self):
        for mode in (0o400, 0o644):
            with self.subTest(mode=mode):
                with open(self.path, 'w'):
                    pass
                os.chmod(self.path, mode)
                with mock.patch.object(update_lock.os, 'fchmod', wraps=os.fchmod) as chmod:
                    with self.assertRaises((ValueError, PermissionError)):
                        self.acquire_checked(self.state)
                    chmod.assert_not_called()
                self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), mode)
                os.unlink(self.path)

    def test_symlink_and_fifo_rejected_without_repair(self):
        for kind in ('symlink', 'fifo'):
            with self.subTest(kind=kind):
                if kind == 'symlink':
                    os.symlink('missing', self.path)
                else:
                    os.mkfifo(self.path, 0o600)
                with mock.patch.object(update_lock.os, 'fchmod', wraps=os.fchmod) as chmod:
                    with self.assertRaises((ValueError, OSError)):
                        self.acquire_checked(self.state)
                    chmod.assert_not_called()
                os.unlink(self.path)

    def test_fchmod_failure_closes_both_descriptors(self):
        opened = []
        real_open = os.open

        def track(*args, **kwargs):
            fd = real_open(*args, **kwargs)
            opened.append(fd)
            return fd

        with mock.patch.object(update_lock.os, 'open', side_effect=track), \
             mock.patch.object(update_lock.os, 'fchmod', side_effect=OSError('failure')):
            with self.assertRaisesRegex(OSError, 'failure'):
                self.acquire_checked(self.state)
        self.assertEqual(len(opened), 2)
        for fd in opened:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_competitor_before_creator_flock(self):
        real_flock = fcntl.flock
        for mask in (0o022, 0o777):
            with self.subTest(mask=oct(mask)), tempfile.TemporaryDirectory() as state:
                path = os.path.join(state, update_lock.LOCK)
                held = []
                entered = False

                def compete(fd, operation):
                    nonlocal entered
                    if not entered:
                        entered = True
                        if mask == 0o777:
                            with self.assertRaises((ValueError, PermissionError)):
                                self.acquire_checked(state)
                        else:
                            held.append(update_lock.acquire(state))
                    return real_flock(fd, operation)

                old = os.umask(mask)
                try:
                    with mock.patch.object(update_lock.fcntl, 'flock', side_effect=compete):
                        if mask == 0o777:
                            sfd, fd = update_lock.acquire(state)
                            os.close(fd)
                            os.close(sfd)
                        else:
                            with self.assertRaises(BlockingIOError):
                                self.acquire_checked(state)
                finally:
                    os.umask(old)
                    for sfd, fd in held:
                        os.close(fd)
                        os.close(sfd)
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
                sfd, fd = update_lock.acquire(state)
                os.close(fd)
                os.close(sfd)

    def test_interrupted_chmod_retry_preserves_lock(self):
        for mask in (0o022, 0o777):
            with self.subTest(mask=oct(mask)), tempfile.TemporaryDirectory() as state:
                path = os.path.join(state, update_lock.LOCK)
                old = os.umask(mask)
                try:
                    with mock.patch.object(update_lock.os, 'fchmod', side_effect=InterruptedError('injected')):
                        with self.assertRaises(InterruptedError):
                            self.acquire_checked(state)
                finally:
                    os.umask(old)
                before = os.stat(path)
                with mock.patch.object(update_lock.os, 'fchmod', wraps=os.fchmod) as chmod:
                    if mask == 0o777:
                        with self.assertRaises((ValueError, PermissionError)):
                            self.acquire_checked(state)
                    else:
                        sfd, fd = update_lock.acquire(state)
                        os.close(fd)
                        os.close(sfd)
                    chmod.assert_not_called()
                after = os.stat(path)
                self.assertEqual((before.st_dev, before.st_ino, before.st_mode),
                                 (after.st_dev, after.st_ino, after.st_mode))

    def test_competing_open_before_creator_chmod_fails_closed(self):
        real_flock = fcntl.flock

        def compete(fd, operation):
            real_flock(fd, operation)
            with self.assertRaises((ValueError, PermissionError, BlockingIOError)):
                self.acquire_checked(self.state)

        old = os.umask(0o777)
        try:
            with mock.patch.object(update_lock.fcntl, 'flock', side_effect=compete):
                sfd, fd = update_lock.acquire(self.state)
        finally:
            os.umask(old)
        os.close(fd)
        os.close(sfd)
