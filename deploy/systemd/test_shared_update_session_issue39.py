import os
import tempfile
import unittest

import update_lock
from local_supervisor import StableLock
from systemd_writer_adapter import SystemdWriters
from test_systemd_writer_adapter import FakeBackend
from transaction_supervisor import ManifestStore, Supervisor, UnsupportedUpdate, stable, trial


@unittest.skipUnless(os.geteuid() == 0, 'update_lock requires root-owned fixtures')
class SharedSessionTests(unittest.TestCase):
    def test_recovery_and_contention_use_update_inode(self):
        with tempfile.TemporaryDirectory() as path:
            generation = {'release': 'a' * 64, 'state': 'old'}
            candidate = {'release': 'b' * 64, 'state': 'new'}
            store = ManifestStore(path)
            store.write(trial(generation, candidate))
            lock = StableLock(path, update_lock_session=True)
            backend = FakeBackend()
            writers = SystemdWriters(lock, backend)
            def validate(value):
                self.assertEqual(value, generation)
                self.assertEqual(store.read(), trial(generation, candidate))
                with self.assertRaises(BlockingIOError):
                    update_lock.acquire(path)
            def callback(update):
                self.assertEqual(store.read(), stable(generation))
                self.assertEqual(os.fstat(lock.fd).st_ino, os.stat(os.path.join(path, update_lock.LOCK)).st_ino)
                with self.assertRaises(BlockingIOError):
                    update_lock.acquire(path)
                with self.assertRaises(UnsupportedUpdate):
                    update(candidate)
            Supervisor(lock, store, writers, None, validate).run(callback)
            self.assertFalse(backend.state['populated'])
            inode = os.stat(os.path.join(path, update_lock.LOCK)).st_ino
            sfd, fd = update_lock.acquire(path)
            try:
                self.assertEqual(inode, os.fstat(fd).st_ino)
            finally:
                os.close(fd)
                os.close(sfd)

    def test_bad_directory_fails_before_backend(self):
        with tempfile.TemporaryDirectory() as path:
            os.chmod(path, 0o755)
            backend = FakeBackend()
            lock = StableLock(path, update_lock_session=True)
            with self.assertRaises(ValueError):
                Supervisor(lock, ManifestStore(path), SystemdWriters(lock, backend), None, lambda _: None).run(lambda _: None)
            self.assertEqual(backend.events, [])


if __name__ == '__main__':
    unittest.main()
