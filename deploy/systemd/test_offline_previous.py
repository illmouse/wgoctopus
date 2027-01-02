import hashlib
import os
import stat
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import offline_previous as previous


@unittest.skipUnless(os.geteuid() == 0, 'snapshot requires root ownership')
class PreviousTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        (self.path / 'source').write_bytes(b'old binary')
        self.src = os.open(self.path / 'source', os.O_RDONLY)
        self.dir = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.src)
        self.addCleanup(os.close, self.dir)
        self.digest = hashlib.sha256(b'old binary').hexdigest()

    def save(self, digest=None):
        previous.save(self.src, self.dir, 'previous', digest or self.digest)

    def test_publishes_verified_copy_without_overwrite(self):
        self.save()
        self.assertEqual((self.path / 'previous').read_bytes(), b'old binary')
        with self.assertRaises(FileExistsError):
            self.save()
        self.assertEqual((self.path / 'previous').read_bytes(), b'old binary')
        self.assertEqual(set(os.listdir(self.dir)), {'source', 'previous'})

    def test_metadata_and_durability_order(self):
        for mode in (0o644, 0o4755):
            with self.subTest(mode=mode):
                os.chown(self.path / 'source', 1234, 1234)
                os.chmod(self.path / 'source', mode)
                events = []
                real_chown, real_chmod = os.fchown, os.fchmod
                real_fsync, real_link = os.fsync, os.link
                def chown(fd, uid, gid):
                    events.append(('chown', uid, gid))
                    return real_chown(fd, uid, gid)
                def chmod(fd, bits):
                    events.append(('chmod', bits))
                    return real_chmod(fd, bits)
                def fsync(fd):
                    events.append(('fsync', 'dir' if fd == self.dir else 'file'))
                    return real_fsync(fd)
                def link(*args, **kwargs):
                    events.append(('link',))
                    return real_link(*args, **kwargs)
                with mock.patch.object(previous.os, 'fchown', side_effect=chown), mock.patch.object(previous.os, 'fchmod', side_effect=chmod), mock.patch.object(previous.os, 'fsync', side_effect=fsync), mock.patch.object(previous.os, 'link', side_effect=link):
                    self.save()
                st = (self.path / 'previous').stat()
                self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (0, 0, 0o755))
                self.assertEqual(events, [('chown', 0, 0), ('chmod', 0o755), ('fsync', 'file'), ('link',), ('fsync', 'dir'), ('fsync', 'dir')])
                (self.path / 'previous').unlink()

    def test_metadata_failure_does_not_publish(self):
        for op in ('fchown', 'fchmod'):
            with self.subTest(op=op), mock.patch.object(previous.os, op, side_effect=OSError('injected')):
                with self.assertRaises(OSError):
                    self.save()
            self.assertEqual(set(os.listdir(self.dir)), {'source'})

    def test_mismatch_and_io_errors_do_not_publish(self):
        with self.assertRaises(ValueError):
            self.save('0' * 64)
        for op in ('pread', 'write', 'link'):
            with self.subTest(op=op), mock.patch.object(previous.os, op, side_effect=OSError('injected')):
                with self.assertRaises(OSError):
                    self.save()
            self.assertEqual(set(os.listdir(self.dir)), {'source'})

    def test_fsync_failure_before_link_does_not_publish(self):
        real_fsync = os.fsync
        calls = 0
        def fail_first(fd):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError('injected')
            return real_fsync(fd)
        with mock.patch.object(previous.os, 'fsync', side_effect=fail_first):
            with self.assertRaises(OSError):
                self.save()
        self.assertEqual(set(os.listdir(self.dir)), {'source'})

    def test_directory_fsync_failure_may_leave_published_file(self):
        real_fsync = os.fsync
        calls = 0
        def fail_second(fd):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError('injected')
            return real_fsync(fd)
        with mock.patch.object(previous.os, 'fsync', side_effect=fail_second):
            with self.assertRaises(OSError):
                self.save()
        self.assertEqual((self.path / 'previous').read_bytes(), b'old binary')


if __name__ == '__main__':
    unittest.main()
