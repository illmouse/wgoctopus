import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import _bounded_state_runner as runner

ROOT = Path(__file__).resolve().parents[2]
VALID = b'{"revision":1,"interfaces":[]}'


class RunnerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory()
        cls.agent = Path(cls.build.name) / 'agent'
        subprocess.run(['go', 'build', '-o', str(cls.agent), './cmd/wgoctopus-agent'], cwd=ROOT, check=True)

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir='/dev/shm')
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name)
        self.fd = os.open(sys.executable, os.O_RDONLY)
        self.addCleanup(os.close, self.fd)

    def fresh(self):
        tmp = tempfile.TemporaryDirectory(dir='/dev/shm')
        self.addCleanup(tmp.cleanup)
        self.workspace = Path(tmp.name)

    def run_code(self, code, **kwargs):
        return runner.run(self.fd, kwargs.get('data', VALID), str(self.workspace),
                          ['-c', code, '{state}'], timeout=kwargs.get('timeout', 2),
                          output_limit=kwargs.get('limit', 1024))

    def assert_quarantined(self, data=VALID):
        self.assertIn('.unfenced', os.listdir(self.workspace))
        if data is not None:
            p = self.workspace / 'state.json'
            self.assertEqual(p.read_bytes(), data)
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(RuntimeError, 'residue'):
            self.run_code('pass')

    def test_real_agent(self):
        fd = os.open(self.agent, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        for data, error in [(VALID, 'fencing unproven'), (None, 'fencing unproven'), (b'invalid', 'checker rejected')]:
            self.fresh()
            with self.subTest(data=data), self.assertRaisesRegex(RuntimeError, error):
                runner.run(fd, data, str(self.workspace), ['--check-state', '--state-dir', '{state}'], timeout=5, output_limit=1024)
            self.assert_quarantined(data)

    def test_exact_output_only(self):
        expected = 'state: valid sha256:' + hashlib.sha256(VALID).hexdigest() + '\n'
        for output, status, error in [(expected, 0, 'fencing unproven'), (expected + 'x', 0, 'checker rejected'),
                                      (expected.upper(), 0, 'checker rejected'), (expected, 1, 'checker rejected'),
                                      ('state: absent\n', 0, 'checker rejected')]:
            self.fresh()
            with self.subTest(output=output, status=status), self.assertRaisesRegex(RuntimeError, error):
                self.run_code(f'import sys; sys.stdout.write({output!r}); sys.exit({status})')
            self.assert_quarantined()

    def test_limit_on_each_stream(self):
        for stream in ('stdout', 'stderr'):
            self.fresh()
            with self.subTest(stream=stream), self.assertRaisesRegex(RuntimeError, 'output limit'):
                self.run_code(f'import sys; sys.{stream}.buffer.write(b"x"*1000000)', limit=100)
            self.assert_quarantined()

    def test_external_reap_never_signals_group(self):
        script = r'''
import os, signal, sys, tempfile
from unittest import mock
import _bounded_state_runner as runner
mode = sys.argv[1]
if mode == 'ignore':
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
original = runner.os.waitid
def reap_first(*args):
    if mode == 'reaper':
        os.waitpid(args[1], 0)
    return original(*args)
with tempfile.TemporaryDirectory(dir='/dev/shm') as workspace:
    fd = os.open(sys.executable, os.O_RDONLY)
    try:
        with mock.patch.object(runner.os, 'waitid', side_effect=reap_first), mock.patch.object(runner.os, 'killpg', side_effect=AssertionError('unsafe signal')):
            try:
                runner.run(fd, b'secret', workspace, ['-c', 'pass', '{state}'], timeout=2, output_limit=1024)
            except ChildProcessError:
                pass
            else:
                raise AssertionError('expected ECHILD')
        assert '.unfenced' in os.listdir(workspace)
        assert open(os.path.join(workspace, 'state.json'), 'rb').read() == b'secret'
    finally:
        os.close(fd)
'''
        for mode in ('ignore', 'reaper'):
            with self.subTest(mode=mode):
                subprocess.run([sys.executable, '-c', script, mode], cwd=Path(__file__).parent, check=True, timeout=10)

    def test_timeout(self):
        with self.assertRaises(TimeoutError):
            self.run_code('import time; time.sleep(.5)', timeout=0.15)
        self.assert_quarantined()

    def test_residue_fails_closed(self):
        (self.workspace / 'state.json').write_bytes(b'old secret')
        with self.assertRaisesRegex(RuntimeError, 'residue'):
            self.run_code('pass')
        self.assertEqual((self.workspace / 'state.json').read_bytes(), b'old secret')

    def test_non_tmpfs_and_untrusted_permissions_refused(self):
        with tempfile.TemporaryDirectory() as disk:
            with self.assertRaisesRegex(ValueError, 'private tmpfs'):
                runner.run(self.fd, b'x', disk, ['{state}'], timeout=1, output_limit=1)
        self.workspace.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'private tmpfs'):
            self.run_code('pass')

    def test_prelaunch_cleanup_error_blocks_retry(self):
        with mock.patch.object(runner.time, 'monotonic', side_effect=[0, 2]), mock.patch.object(runner.os, 'unlink', side_effect=PermissionError('cleanup failed')):
            with self.assertRaises(PermissionError):
                self.run_code('pass', timeout=1)
        with self.assertRaisesRegex(RuntimeError, 'residue'):
            self.run_code('pass')

    def test_executable_fd_survives_path_swap(self):
        with tempfile.TemporaryDirectory() as disk:
            path = Path(disk) / 'executable'
            path.symlink_to(self.agent)
            fd = os.open(path, os.O_RDONLY)
            try:
                path.unlink()
                path.symlink_to('/bin/false')
                with self.assertRaisesRegex(RuntimeError, 'fencing unproven'):
                    runner.run(fd, VALID, str(self.workspace), ['--check-state', '--state-dir', '{state}'], timeout=5, output_limit=1024)
            finally:
                os.close(fd)
            self.assert_quarantined()

    def test_escaped_descendant_holds_pipe_after_leader_exit(self):
        with tempfile.TemporaryDirectory(dir='/dev/shm') as outside:
            pidfile = Path(outside) / 'pid'
            child = 'import os,time; os.setsid(); open(%r, "w").write(str(os.getpid())); time.sleep(30)' % str(pidfile)
            leader = 'import subprocess,time; subprocess.Popen([%r, "-c", %r]); time.sleep(.2)' % (sys.executable, child)
            try:
                with self.assertRaises(TimeoutError):
                    self.run_code(leader, timeout=1)
                pid = int(pidfile.read_text())
                os.kill(pid, 0)  # Escaped descendant survived killpg.
                self.assert_quarantined()
            finally:
                if pidfile.exists():
                    try:
                        os.kill(int(pidfile.read_text()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_concurrent_retry_is_blocked_then_quarantined(self):
        with tempfile.TemporaryDirectory(dir='/dev/shm') as outside:
            ready = Path(outside) / 'ready'
            errors = []
            def first():
                try:
                    self.run_code('import time; open(%r, "w").close(); time.sleep(1.5)' % str(ready), timeout=1)
                except Exception as exc:
                    errors.append(exc)
            thread = threading.Thread(target=first)
            thread.start()
            try:
                end = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < end:
                    time.sleep(.01)
                self.assertTrue(ready.exists())
                with self.assertRaises(BlockingIOError):
                    self.run_code('pass')
            finally:
                thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], TimeoutError)
            self.assert_quarantined()


if __name__ == '__main__':
    unittest.main()
