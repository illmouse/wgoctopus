import errno
import fcntl
import hashlib
import importlib.util
import os
import tempfile
import unittest
import subprocess
import sys

import update_lock
from pathlib import Path
from unittest import mock


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


u = load('updater', 'update-agent.py')
gate = load('gate', 'check-update-gate.py')


class UpdateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / 'state'
        self.state.mkdir()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.verify = mock.patch.object(update_lock, 'verify')
        self.verify.start()
        self.addCleanup(self.verify.stop)
        guard_patch = mock.patch.object(u, 'require_stopped')
        self.guard = guard_patch.start()
        self.addCleanup(guard_patch.stop)
        self.chown = mock.patch.object(u.os, 'fchown')
        self.chown.start()
        self.addCleanup(self.chown.stop)
        self.candidate = self.root / 'candidate'
        self.dest = self.bin / 'agent'
        self.candidate.write_bytes(b'new')
        self.dest.write_bytes(b'old')
        self.digest = hashlib.sha256(b'new').hexdigest()

    def stage(self, digest=None):
        u._stage(str(self.candidate), str(self.dest), str(self.state), digest or self.digest)

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_stage_and_gate(self):
        self.assertEqual(gate.check(str(self.state)), 0)
        self.stage()
        self.assertEqual(self.dest.read_bytes(), b'new')
        self.assertEqual((self.bin / 'agent.previous').read_bytes(), b'old')
        self.assertEqual(gate.check(str(self.state)), 1)
        with self.assertRaises(ValueError):
            self.stage()

    def test_public_stage_is_blocked(self):
        with self.assertRaisesRegex(ValueError, 'serialization'):
            u.stage('candidate', u.DESTINATION, u.STATE_DIRECTORY, self.digest)
        with self.assertRaisesRegex(ValueError, 'match'):
            u.stage('candidate', str(self.dest), str(self.state), self.digest)

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_failure_after_marker_link(self):
        real_link = os.link
        def link(*args, **kwargs):
            real_link(*args, **kwargs)
            if args[1] == u.MARKER:
                raise OSError('after marker link')
        with mock.patch.object(u.os, 'link', side_effect=link):
            with self.assertRaises(OSError):
                self.stage()
        self.assertEqual(self.dest.read_bytes(), b'old')
        self.assertEqual(gate.check(str(self.state)), 1)

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_failure_after_replace(self):
        real_replace = os.replace
        def replace(*args, **kwargs):
            real_replace(*args, **kwargs)
            raise OSError('after replace')
        with mock.patch.object(u.os, 'replace', side_effect=replace):
            with self.assertRaises(OSError):
                self.stage()
        self.assertEqual(self.dest.read_bytes(), b'new')
        self.assertEqual(gate.check(str(self.state)), 1)

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_existing_backup_is_never_overwritten(self):
        backup = self.bin / 'agent.previous'
        backup.write_bytes(b'preserve')
        with self.assertRaises(FileExistsError):
            self.stage()
        self.assertEqual(backup.read_bytes(), b'preserve')
        self.assertEqual(self.dest.read_bytes(), b'old')
        self.assertFalse((self.state / u.MARKER).exists())

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_failure_syncing_destination_after_replace_keeps_gate_closed(self):
        real_sync, real_replace = os.fsync, os.replace
        replaced = False

        def replace(*args, **kwargs):
            nonlocal replaced
            real_replace(*args, **kwargs)
            replaced = True

        def sync(fd):
            if replaced and os.readlink('/proc/self/fd/%d' % fd) == str(self.bin):
                raise OSError('injected destination directory sync failure')
            return real_sync(fd)

        with mock.patch.object(u.os, 'replace', side_effect=replace), mock.patch.object(u.os, 'fsync', side_effect=sync):
            with self.assertRaisesRegex(OSError, 'directory sync failure'):
                self.stage()
        self.assertEqual(self.dest.read_bytes(), b'new')
        self.assertEqual((self.bin / 'agent.previous').read_bytes(), b'old')
        self.assertEqual(gate.check(str(self.state)), 1)

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_guard_refusal_before_staging_writes(self):
        self.guard.side_effect = ValueError('not stopped')
        with self.assertRaisesRegex(ValueError, 'not stopped'):
            self.stage()
        self.assertEqual(self.dest.read_bytes(), b'old')
        self.assertEqual(sorted(p.name for p in self.bin.iterdir()), ['agent'])
        self.assertFalse((self.state / u.MARKER).exists())

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_bad_digest(self):
        with self.assertRaises(ValueError):
            self.stage('0' * 64)
        self.assertEqual(self.dest.read_bytes(), b'old')
        self.assertFalse((self.state / u.MARKER).exists())

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_symlinks(self):
        self.candidate.unlink()
        self.candidate.symlink_to(self.dest)
        with self.assertRaises(OSError):
            self.stage()
        (self.state / u.MARKER).symlink_to('missing')
        self.assertEqual(gate.check(str(self.state)), 1)

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_flock(self):
        with open(self.state / update_lock.LOCK, 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.stage()
        self.assertEqual(self.dest.read_bytes(), b'old')

    def test_held_update_lock_blocks_launch_without_side_effects(self):
        launch = load('launcher_locked', 'launch-agent.py')
        lock_path = self.state / update_lock.LOCK
        with open(lock_path, 'w') as holder:
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            before_env = dict(os.environ)
            before_state = sorted(self.state.iterdir())
            descriptors = {}
            real_flock = fcntl.flock
            flock_blocked = []

            def record_verify(fd, directory=False):
                descriptors['state' if directory else 'lock'] = fd

            def checked_flock(fd, operation):
                self.assertEqual(operation, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(fd, descriptors['lock'])
                actual, expected = os.fstat(fd), os.fstat(holder.fileno())
                self.assertEqual((actual.st_dev, actual.st_ino), (expected.st_dev, expected.st_ino))
                try:
                    return real_flock(fd, operation)
                except BlockingIOError as exc:
                    flock_blocked.append(exc)
                    raise

            with (mock.patch.object(launch, 'STATE', str(self.state)),
                  mock.patch.object(update_lock, 'verify', side_effect=record_verify),
                  mock.patch.object(update_lock.fcntl, 'flock', side_effect=checked_flock) as flock,
                  mock.patch.object(launch, 'require_no_marker') as check_marker,
                  mock.patch.object(launch.os, 'set_inheritable') as set_inheritable,
                  mock.patch.object(launch.os, 'execv') as execute):
                with self.assertRaises(BlockingIOError) as raised:
                    launch.launch()
            flock.assert_called_once()
            self.assertEqual(flock_blocked, [raised.exception])
            self.assertEqual(set(descriptors), {'state', 'lock'})
            for fd in descriptors.values():
                with self.assertRaises(OSError) as closed:
                    os.fstat(fd)
                self.assertEqual(closed.exception.errno, errno.EBADF)
            check_marker.assert_not_called()
            set_inheritable.assert_not_called()
            execute.assert_not_called()
            self.assertEqual(dict(os.environ), before_env)
            self.assertEqual(sorted(self.state.iterdir()), before_state)
            self.assertEqual(self.dest.read_bytes(), b'old')
            self.assertEqual(sorted(p.name for p in self.bin.iterdir()), ['agent'])

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_shared_lock_blocks_launch_and_stage(self):
        launch = load('launcher', 'launch-agent.py')
        sfd, fd = update_lock.acquire(str(self.state))
        try:
            with mock.patch.object(launch, 'STATE', str(self.state)):
                with self.assertRaises(BlockingIOError):
                    launch.launch()
            with self.assertRaises(BlockingIOError):
                self.stage()
        finally:
            os.close(fd)
            os.close(sfd)

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_update_launch_race_and_crash(self):
        launch = load('launcher_race', 'launch-agent.py')
        ready_r, ready_w = os.pipe()
        resume_r, resume_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(ready_r)
                os.close(resume_w)
                real_link = os.link
                def link(*args, **kwargs):
                    real_link(*args, **kwargs)
                    if args[1] == u.MARKER:
                        os.write(ready_w, b'1')
                        os.read(resume_r, 1)
                        os._exit(42)
                with mock.patch.object(u.os, 'link', side_effect=link):
                    self.stage()
            except BaseException:
                os._exit(99)
            os._exit(98)
        os.close(ready_w)
        os.close(resume_r)
        try:
            self.assertEqual(os.read(ready_r, 1), b'1')
            with mock.patch.object(launch, 'STATE', str(self.state)), mock.patch.object(launch.os, 'execv') as execute:
                with self.assertRaises(BlockingIOError):
                    launch.launch()
                execute.assert_not_called()
            os.write(resume_w, b'1')
        finally:
            os.close(ready_r)
            os.close(resume_w)
            _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 42)
        self.assertEqual(self.dest.read_bytes(), b'old')
        with mock.patch.object(launch, 'STATE', str(self.state)):
            with self.assertRaises(ValueError):
                launch.launch()

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_cleanup_fsyncs_directory(self):
        events = []
        real_unlink, real_sync = os.unlink, os.fsync
        def unlink(path, *args, **kwargs):
            events.append(('unlink', str(path)))
            return real_unlink(path, *args, **kwargs)
        def sync(fd):
            events.append(('sync', os.readlink('/proc/self/fd/%d' % fd)))
            return real_sync(fd)
        with mock.patch.object(u.os, 'unlink', side_effect=unlink), mock.patch.object(u.os, 'fsync', side_effect=sync):
            with self.assertRaises(ValueError):
                self.stage('0' * 64)
        i = next(i for i, event in enumerate(events) if event[0] == 'unlink' and 'candidate-' in event[1])
        self.assertEqual(events[i + 1], ('sync', str(self.bin)))

    def test_lock_cloexec(self):
        sfd, fd = update_lock.acquire(str(self.state))
        try:
            self.assertFalse(os.get_inheritable(fd))
            self.assertFalse(os.get_inheritable(sfd))
            result = subprocess.run([sys.executable, '-c',
                'import os,sys; p=sys.argv[1]; print(os.path.exists(p))',
                '/proc/self/fd/%d' % fd], capture_output=True, text=True, close_fds=False, check=True)
            self.assertEqual(result.stdout.strip(), 'False')
        finally:
            os.close(fd)
            os.close(sfd)

    def test_launcher_refuses_marker(self):
        launch = load('launcher_gate', 'launch-agent.py')
        (self.state / u.MARKER).symlink_to('missing')
        with mock.patch.object(launch, 'STATE', str(self.state)), mock.patch.object(launch.os, 'execv') as execute:
            with self.assertRaises(ValueError):
                launch.launch()
            execute.assert_not_called()

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_fsync_order_and_failure(self):
        events = []
        real_fsync, real_replace = os.fsync, os.replace
        def sync(fd):
            events.append(('sync', os.readlink('/proc/self/fd/%d' % fd)))
            return real_fsync(fd)
        def replace(*args, **kwargs):
            events.append(('replace', ''))
            return real_replace(*args, **kwargs)
        with mock.patch.object(u.os, 'fsync', side_effect=sync), mock.patch.object(u.os, 'replace', side_effect=replace):
            self.stage()
        r = events.index(('replace', ''))
        self.assertTrue(any('pending-' in path for op, path in events[:r] if op == 'sync'))
        self.assertIn(('sync', str(self.state)), events[:r])
        self.assertIn(('sync', str(self.bin)), events[:r])
        self.assertEqual(events[-1], ('sync', str(self.bin)))

    @unittest.skip('historical staging test: staging is disabled pending validation and fencing')
    def test_marker_sync_failure_never_replaces(self):
        real = os.fsync
        def sync(fd):
            if 'pending-' in os.readlink('/proc/self/fd/%d' % fd):
                raise OSError('injected')
            real(fd)
        with mock.patch.object(u.os, 'fsync', side_effect=sync):
            with self.assertRaises(OSError):
                self.stage()
        self.assertEqual(self.dest.read_bytes(), b'old')
        self.assertEqual(gate.check(str(self.state)), 0)


if __name__ == '__main__':
    unittest.main()
