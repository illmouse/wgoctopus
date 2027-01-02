import shlex
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

import update_lock


@unittest.skipUnless(os.geteuid() == 0 and os.environ.get('WGOCTOPUS_TEST_AGENT'),
                     'requires root and WGOCTOPUS_TEST_AGENT test binary')
class LifetimeLockTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / 'state'
        self.state.mkdir(mode=0o700)
        self.agent = os.environ['WGOCTOPUS_TEST_AGENT']
        self.launcher = str(Path(__file__).with_name('launch-agent.py'))

    def start_launcher(self):
        script = '''import importlib.util,sys
spec=importlib.util.spec_from_file_location('launcher',sys.argv[1])
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
m.STATE=sys.argv[2]; m.AGENT=sys.argv[3]; m.launch()
'''
        env = dict(os.environ, WGOCTOPUS_LISTEN='127.0.0.1:0', WGOCTOPUS_TOKEN='test')
        # The fixed token-file argument must exist; use a test-only exec wrapper.
        wrapper = Path(self.tmp.name) / 'wrapper'
        wrapper.write_text('#!/bin/sh\nexec ' + shlex.quote(self.agent) + ' --state-dir=' + shlex.quote(str(self.state)) + ' --listen=127.0.0.1:0 --token=test --keeper-disable\n')
        wrapper.chmod(0o700)
        return subprocess.Popen([sys.executable, '-c', script, self.launcher, str(self.state), str(wrapper)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def acquire(self):
        sfd, fd = update_lock.acquire(str(self.state))
        os.close(fd)
        os.close(sfd)

    def test_exec_lifetime_and_death(self):
        p = self.start_launcher()
        self.addCleanup(p.stderr.close)
        self.addCleanup(lambda: p.poll() is None and (p.kill(), p.wait()))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if p.poll() is not None:
                self.fail('agent exited: ' + p.stderr.read().decode())
            try:
                self.acquire()
            except BlockingIOError:
                # Wait until the Go binary has actually replaced the launcher.
                if os.readlink('/proc/%d/exe' % p.pid) == self.agent:
                    break
            time.sleep(.02)
        else:
            self.fail('agent did not exec and hold lock')
        time.sleep(.2)
        with self.assertRaises(BlockingIOError):
            self.acquire()
        contender = self.start_launcher()
        _, err = contender.communicate(timeout=5)
        self.assertNotEqual(contender.returncode, 0)
        self.assertIn(b'BlockingIOError', err)
        p.kill()
        p.wait(timeout=5)
        self.acquire()

    def test_pending_refuses_exec(self):
        (self.state / update_lock.MARKER).write_text('pending')
        p = self.start_launcher()
        _, err = p.communicate(timeout=5)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn(b'unfinished update', err)
        self.acquire()

    def run_agent(self, env=None):
        variables = dict(os.environ)
        variables.pop('WGOCTOPUS_UPDATE_LOCK_DIR', None)
        variables.pop('WGOCTOPUS_UPDATE_LOCK_FD', None)
        variables.update(env or {})
        return subprocess.run([self.agent, '--listen=127.0.0.1:0', '--token=test',
                               '--keeper-disable', '--state-dir=' + str(self.state)],
                              env=variables, capture_output=True, timeout=5)

    def test_missing_fd_option(self):
        result = self.run_agent({'WGOCTOPUS_UPDATE_LOCK_DIR': str(self.state)})
        self.assertEqual(result.returncode, 78, result.stderr)
        self.assertIn(b'incomplete managed lock options', result.stderr)

    def test_direct_pending(self):
        (self.state / update_lock.MARKER).write_text('pending')
        result = self.run_agent()
        self.assertEqual(result.returncode, 78, result.stderr)
        self.assertIn(b'unfinished update', result.stderr)

    def test_foreign_lock_not_modified(self):
        path = self.state / update_lock.LOCK
        path.write_text('foreign')
        path.chmod(0o644)
        before = path.stat()
        result = self.run_agent()
        self.assertEqual(result.returncode, 78, result.stderr)
        after = path.stat()
        self.assertEqual((before.st_ino, before.st_mode), (after.st_ino, after.st_mode))
        self.assertEqual(path.read_text(), 'foreign')

    def test_forged_unlocked_fd_refused(self):
        path = self.state / update_lock.LOCK
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            env = dict(os.environ, WGOCTOPUS_UPDATE_LOCK_FD=str(fd))
            result = subprocess.run([self.agent, '--listen=127.0.0.1:0', '--token=test', '--keeper-disable', '--state-dir=' + str(self.state)], env=env, pass_fds=(fd,), capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 78, result.stderr)
            self.assertIn(b'does not hold exclusive update lock', result.stderr)
        finally:
            os.close(fd)
