import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import _inherited_lock_child as handoff
import update_lock
from local_supervisor import StableLock


class HandoffTests(unittest.TestCase):
    def test_contract_and_exec_failure(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(update_lock, 'verify'):
            lock = StableLock(root, update_lock_session=True)
            with lock:
                with self.assertRaises(FileNotFoundError):
                    handoff.spawn(lock, ['/no/such/executable'])
                with self.assertRaises(BlockingIOError):
                    update_lock.acquire(root)
                for option in ('pass_fds', 'close_fds'):
                    with self.assertRaisesRegex(ValueError, 'managed by handoff'):
                        handoff.spawn(lock, [sys.executable], **{option: ()})
            with self.assertRaisesRegex(RuntimeError, 'not held'):
                handoff.spawn(lock, [sys.executable])
            with self.assertRaisesRegex(ValueError, 'session required'):
                handoff.spawn(StableLock(root), [sys.executable])

    @unittest.skipUnless(hasattr(os, 'fork'), 'requires fork')
    def test_forked_process_cannot_use_lock_object(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(update_lock, 'verify'):
            with StableLock(root, update_lock_session=True) as lock:
                pid = os.fork()
                if pid == 0:
                    try:
                        handoff.spawn(lock, [sys.executable])
                    except RuntimeError as exc:
                        os._exit(0 if 'after fork' in str(exc) else 1)
                    except BaseException:
                        os._exit(2)
                    os._exit(3)
                _, status = os.waitpid(pid, 0)
                self.assertTrue(os.WIFEXITED(status))
                self.assertEqual(os.WEXITSTATUS(status), 0)

    def test_close_failure_is_propagated_and_session_not_reused(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(update_lock, 'verify'):
            lock = StableLock(root, update_lock_session=True)
            lock.__enter__()
            fd = lock.fd
            try:
                with mock.patch.object(os, 'close', side_effect=OSError('close failed')):
                    with self.assertRaisesRegex(OSError, 'close failed'):
                        lock.__exit__(None, None, None)
                self.assertEqual(lock.fd, fd)
                with self.assertRaisesRegex(RuntimeError, 'poisoned'):
                    lock.__enter__()
                with self.assertRaises(BlockingIOError):
                    update_lock.acquire(root)
            finally:
                os.close(fd)


if __name__ == '__main__':
    unittest.main()
