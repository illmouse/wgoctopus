import hashlib
import os
import stat
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import _offline_transaction as tx
import offline_marker
import update_lock


def digest(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skip('historical staging tests: staging is disabled pending validation and fencing')
@unittest.skipUnless(os.geteuid() == 0, 'state primitives require root ownership')
class TransactionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.state = root / 'state'
        self.bin = root / 'bin'
        self.state.mkdir(mode=0o700)
        self.bin.mkdir()
        (self.state / 'state.json').write_bytes(b'state')
        (self.state / 'state.json').chmod(0o600)
        (self.bin / 'agent').write_bytes(b'A')
        (self.bin / 'candidate').write_bytes(b'B')
        self.sfd = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY)
        self.dfd = os.open(self.bin, os.O_RDONLY | os.O_DIRECTORY)
        self.bfd = os.open(self.bin / 'candidate', os.O_RDONLY)
        for fd in (self.sfd, self.dfd, self.bfd):
            self.addCleanup(os.close, fd)
        patcher = mock.patch.object(tx.stopped_guard, 'require_stopped')
        self.guard = patcher.start()
        self.addCleanup(patcher.stop)

    def stage(self, a=None, b=None):
        tx._stage(self.sfd, self.dfd, 'agent', 'previous', self.bfd,
                  a or digest(b'A'), b or digest(b'B'))

    def test_success_leaves_durable_evidence(self):
        self.stage()
        self.assertEqual((self.bin / 'agent').read_bytes(), b'B')
        self.assertEqual((self.bin / 'previous').read_bytes(), b'A')
        marker = offline_marker.verify_recovery(self.sfd, digest(b'A'), digest(b'B'))
        self.assertEqual(marker['state']['sha256'], digest(b'state'))
        self.assertEqual(self.guard.call_count, 3)

    def test_candidate_metadata_is_not_inherited(self):
        (self.bin / 'agent').chmod(0o644)
        os.chown(self.bin / 'candidate', 1234, 1234)
        (self.bin / 'candidate').chmod(0o4755)
        self.stage()
        for name in ('agent', 'previous'):
            st = (self.bin / name).stat()
            self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (0, 0, 0o755))

    def test_unsafe_staged_metadata_blocks_replacement(self):
        real = tx.offline_previous.save
        def save(*args):
            real(*args)
            if args[2].startswith('.offline-candidate-'):
                (self.bin / args[2]).chmod(0o4755)
        with mock.patch.object(tx.offline_previous, 'save', side_effect=save):
            with self.assertRaisesRegex(ValueError, 'unsafe snapshot'):
                self.stage()
        self.assertEqual((self.bin / 'agent').read_bytes(), b'A')

    def test_wrong_trusted_digests_and_existing_marker_fail(self):
        with self.assertRaises(ValueError):
            self.stage(a=digest(b'wrong'))
        with self.assertRaises(ValueError):
            self.stage(b=digest(b'wrong'))
        self.assertEqual((self.bin / 'agent').read_bytes(), b'A')
        # The failed second attempt left previous; an existing marker still blocks.
        (self.state / update_lock.MARKER).write_bytes(b'x')
        with self.assertRaises(ValueError):
            self.stage()

    def test_state_change_before_marker_refuses(self):
        real = tx.offline_previous.save
        def save(*args):
            real(*args)
            if args[2].startswith('.offline-candidate-'):
                (self.state / 'state.json').write_bytes(b'changed')
        with mock.patch.object(tx.offline_previous, 'save', side_effect=save):
            with self.assertRaises(ValueError):
                self.stage()
        self.assertFalse((self.state / update_lock.MARKER).exists())
        self.assertEqual((self.bin / 'agent').read_bytes(), b'A')

    def test_guard_failure_after_marker_retains_evidence(self):
        self.guard.side_effect = [None, None, ValueError('not stopped')]
        with self.assertRaises(ValueError):
            self.stage()
        self.assertTrue((self.state / update_lock.MARKER).exists())
        self.assertEqual((self.bin / 'agent').read_bytes(), b'A')
        self.assertEqual((self.bin / 'previous').read_bytes(), b'A')

    def test_replace_failure_and_post_replace_fsync_failure(self):
        with mock.patch.object(tx.os, 'replace', side_effect=OSError('crash')):
            with self.assertRaises(OSError):
                self.stage()
        self.assertTrue((self.state / update_lock.MARKER).exists())
        self.assertEqual((self.bin / 'agent').read_bytes(), b'A')

    def test_post_replace_fsync_failure_is_ambiguous(self):
        real_replace = os.replace
        real_fsync = os.fsync
        replaced = False
        def replace(*args, **kwargs):
            nonlocal replaced
            real_replace(*args, **kwargs)
            replaced = True
        def fsync(fd):
            if replaced and fd == self.dfd:
                raise OSError('injected fsync failure')
            real_fsync(fd)
        with mock.patch.object(tx.os, 'replace', side_effect=replace), mock.patch.object(tx.os, 'fsync', side_effect=fsync):
            with self.assertRaises(OSError):
                self.stage()
        self.assertEqual((self.bin / 'agent').read_bytes(), b'B')
        self.assertTrue((self.state / update_lock.MARKER).exists())

    def test_marker_publication_failure_never_replaces(self):
        with mock.patch.object(tx.offline_marker, 'publish_bytes', side_effect=OSError('crash')):
            with self.assertRaises(OSError):
                self.stage()
        self.assertEqual((self.bin / 'agent').read_bytes(), b'A')


if __name__ == '__main__':
    unittest.main()
