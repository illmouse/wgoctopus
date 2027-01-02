import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import update_lock
from local_supervisor import StableLock, LocalProcesses
import _inherited_lock_child as handoff


class Fence:
    def stop_and_verify(self, timeout):
        pass


class HandoffTest(unittest.TestCase):
    def test_supervisor_child_retains_same_lock_until_exit(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(update_lock, 'verify'):
            lock = StableLock(root, update_lock_session=True)
            code = ("import os,sys,fcntl; fd=int(os.environ['WGOCTOPUS_UPDATE_LOCK_FD']); "
                    "print(os.fstat(fd).st_ino, flush=True); sys.stdin.readline()")
            with lock:
                processes = LocalProcesses(lambda _: [sys.executable, '-c', code], Fence(), lock=lock)
                processes.stop_all()
                # Use a pipe to keep the child alive while the parent closes its copy.
                with mock.patch.object(handoff.subprocess, 'Popen', wraps=subprocess.Popen) as popen:
                    child = handoff.spawn(lock, [sys.executable, '-c', code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                    self.assertEqual(int(child.stdout.readline()), os.fstat(lock.fd).st_ino)
                    self.assertEqual(popen.call_args.kwargs['pass_fds'], (lock.fd,))
                    with self.assertRaises(BlockingIOError):
                        update_lock.acquire(root)
            try:
                with self.assertRaises(BlockingIOError):
                    update_lock.acquire(root)
                child.stdin.close()
                self.assertEqual(child.wait(timeout=5), 0)
                sfd, fd = update_lock.acquire(root)
                os.close(fd)
                os.close(sfd)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                child.stdout.close()

    def test_failure_retains_owner_and_closed_session_rejects(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(update_lock, 'verify'):
            lock = StableLock(root, update_lock_session=True)
            with lock:
                with self.assertRaises(FileNotFoundError):
                    handoff.spawn(lock, ['/no/such/executable'])
                with self.assertRaises(BlockingIOError):
                    update_lock.acquire(root)
            with self.assertRaisesRegex(RuntimeError, 'not held'):
                handoff.spawn(lock, [sys.executable])

if __name__ == '__main__':
    unittest.main()
