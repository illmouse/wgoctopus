import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import local_supervisor as local
import transaction_supervisor as tx
import update_lock


class LocalMarkerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name)

    def ownership_override(self):
        original = update_lock.verify
        real_fstat = os.fstat

        def verify(fd, directory=False, new=False):
            class RootOwned:
                def __init__(self, value):
                    self.value = value
                st_uid = 0
                st_gid = 0
                def __getattr__(self, name):
                    return getattr(self.value, name)
            with mock.patch.object(update_lock.os, 'fstat', side_effect=lambda n: RootOwned(real_fstat(n))):
                return original(fd, directory=directory, new=new)
        return mock.patch.object(update_lock, 'verify', side_effect=verify)

    def test_marker_blocks_recovery_without_mutation_and_releases_lock(self):
        old = {'release': 'a' * 64, 'state': 'old'}
        new = {'release': 'b' * 64, 'state': 'new'}
        store = tx.ManifestStore(self.state)
        store.write(tx.trial(old, new))
        manifest = self.state / 'manifest.json'
        before = (manifest.read_bytes(), manifest.stat().st_ino)
        marker = self.state / update_lock.MARKER
        marker.write_bytes(b'pending')
        marker_before = (marker.read_bytes(), marker.stat().st_ino, marker.stat().st_mode)
        processes = mock.Mock()
        lock = local.StableLock(self.state, update_lock_session=True)
        supervisor = tx.Supervisor(lock, store, processes, mock.Mock(), mock.Mock())
        with self.ownership_override():
            with self.assertRaisesRegex(ValueError, 'unfinished update'):
                supervisor.run(mock.Mock())
            self.assertIsNone(lock.fd)
            self.assertEqual(lock.session, 0)
            processes.assert_not_called()
            self.assertEqual(processes.method_calls, [])
            self.assertEqual((manifest.read_bytes(), manifest.stat().st_ino), before)
            self.assertEqual((marker.read_bytes(), marker.stat().st_ino, marker.stat().st_mode), marker_before)
            sfd, fd = update_lock.acquire(self.state)
            os.close(fd)
            os.close(sfd)

    def test_contention_and_marker_check_under_lock(self):
        lock = local.StableLock(self.state, update_lock_session=True)
        with self.ownership_override():
            with lock:
                with self.assertRaises(BlockingIOError):
                    update_lock.acquire(self.state)
            with local.StableLock(self.state, update_lock_session=True):
                pass

    def test_marker_check_error_closes_both_descriptors(self):
        lock = local.StableLock(self.state, update_lock_session=True)
        acquired = []
        real_acquire = update_lock.acquire
        def acquire(path):
            pair = real_acquire(path)
            acquired.extend(pair)
            return pair
        with self.ownership_override(), mock.patch.object(update_lock, 'acquire', side_effect=acquire), \
                mock.patch.object(update_lock, 'require_no_marker', side_effect=OSError('stat failed')):
            with self.assertRaisesRegex(OSError, 'stat failed'):
                lock.__enter__()
        self.assertIsNone(lock.fd)
        for fd in acquired:
            with self.assertRaises(OSError):
                os.fstat(fd)

    @unittest.skipUnless(os.geteuid() == 0, 'requires root for real ownership contract')
    def test_root_real_ownership_contract(self):
        lock = local.StableLock(self.state, update_lock_session=True)
        with lock:
            st = os.fstat(lock.fd)
            self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (0, 0, 0o600))
            with self.assertRaises(BlockingIOError):
                update_lock.acquire(self.state)
        (self.state / update_lock.MARKER).write_text('pending')
        with self.assertRaisesRegex(ValueError, 'unfinished update'):
            lock.__enter__()
        self.assertIsNone(lock.fd)
        sfd, fd = update_lock.acquire(self.state)
        os.close(fd)
        os.close(sfd)


if __name__ == '__main__':
    unittest.main()
