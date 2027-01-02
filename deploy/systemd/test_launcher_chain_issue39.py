import os
import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import update_lock
from local_supervisor import LocalProcesses, StableLock


class Fence:
    def stop_and_verify(self, timeout):
        pass


class LauncherChainTests(unittest.TestCase):
    def test_stale_fence_requires_new_stop(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(update_lock, 'verify'):
            lock = StableLock(root, update_lock_session=True)
            processes = LocalProcesses(lambda _: [sys.executable, '-c', 'import time; time.sleep(60)'], Fence(), lock=lock)
            generation = {'release': 'a' * 64, 'state': 'test'}
            with lock:
                processes.stop_all()
            with lock:
                with self.assertRaisesRegex(RuntimeError, 'session changed'):
                    processes.start_stable(generation)
                processes.stop_all()
                child = processes.start_stable(generation)
                try:
                    self.assertIsNone(child.poll())
                finally:
                    processes.stop_all()

    def test_inherited_lock_survives_launcher_exec(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(update_lock, 'verify'):
            generation = {'release': 'a' * 64, 'state': 'generation-a'}
            state = Path(root) / 'generations' / generation['state']
            state.mkdir(parents=True, mode=0o700)
            agent = Path(root) / 'fake-agent'
            agent.write_text('#!' + sys.executable + '\n' +
                "import os,sys\nfd=int(os.environ['WGOCTOPUS_UPDATE_LOCK_FD'])\n"
                "import json\nprint(json.dumps([os.fstat(fd).st_ino, sys.argv, dict(os.environ)]), flush=True)\nsys.stdin.readline()\n")
            agent.chmod(0o700)
            launcher = str(Path(__file__).with_name('launch-agent.py').resolve())
            bootstrap = ("import runpy,sys,update_lock,fcntl; "
                         "update_lock.verify=lambda *a,**k: None; fcntl.flock=lambda *a: (_ for _ in ()).throw(AssertionError('unexpected flock')); "
                         "m=runpy.run_path(sys.argv[1]); "
                         "m['launch'].__globals__.update(STATE=sys.argv[2],AGENT=sys.argv[3]); "
                         "m['launch']()")
            read_fd, write_fd = os.pipe()
            child = None
            try:
                with StableLock(root, update_lock_session=True) as lock:
                    processes = LocalProcesses(lambda _: [sys.executable, '-c', bootstrap, launcher, root, str(agent)], Fence(), lock=lock)
                    processes.stop_all()
                    with mock.patch('subprocess.Popen', wraps=subprocess.Popen) as popen:
                        # Preserve LocalProcesses' real launch path while connecting test pipes.
                        def launch(*args, **kwargs):
                            kwargs.update(stdin=read_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                            return popen(*args, **kwargs)
                        with mock.patch('_inherited_lock_child.subprocess.Popen', side_effect=launch):
                            child = processes.start_stable(generation)
                    self.assertTrue(select.select([child.stdout], [], [], 5)[0], 'agent startup timeout')
                    inode, argv, env = json.loads(child.stdout.readline())
                    self.assertEqual(inode, os.fstat(lock.fd).st_ino)
                    self.assertEqual(argv[1:], ['--token-file=/etc/wgoctopus/agent.token', '--state-dir=' + str(state)])
                    self.assertEqual(env['WGOCTOPUS_UPDATE_LOCK_DIR'], root)
                    self.assertNotIn('WGOCTOPUS_STATE_DIR', env)
                    with self.assertRaises(BlockingIOError):
                        update_lock.acquire(root)
                with self.assertRaises(BlockingIOError):
                    update_lock.acquire(root)
                os.close(write_fd)
                write_fd = None
                self.assertEqual(child.wait(timeout=5), 0, child.stderr.read())
                sfd, fd = update_lock.acquire(root)
                os.close(fd)
                os.close(sfd)
            finally:
                os.close(read_fd)
                if write_fd is not None:
                    os.close(write_fd)
                if child is not None:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=5)
                    child.stdout.close()
                    child.stderr.close()
