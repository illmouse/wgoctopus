import hashlib
import os
from pathlib import Path
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest import mock

import offline_state
from update_lock import LOCK, MARKER


class OfflineStateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)

    def test_absence_and_digest(self):
        (self.path / LOCK).touch()
        self.assertEqual(offline_state.snapshot(self.fd), {'present': False, 'sha256': None})
        state = self.path / 'state.json'
        state.write_bytes(b'{}')
        state.chmod(0o600)
        # Production requires root ownership; tests run unprivileged.
        with self.root_metadata():
            self.assertEqual(offline_state.snapshot(self.fd), {'present': True, 'sha256': hashlib.sha256(b'{}').hexdigest()})

    def test_exact_bytes_and_empty(self):
        self.assertIsNone(offline_state.read_bytes(self.fd))
        state = self.path / 'state.json'
        for data in (b'', b' { \n  "x" : 1 }\n'):
            state.write_bytes(data)
            state.chmod(0o600)
            with self.root_metadata():
                self.assertEqual(offline_state.read_bytes(self.fd), data)
                self.assertEqual(offline_state.snapshot(self.fd), {
                    'present': True, 'sha256': hashlib.sha256(data).hexdigest()})

    def root_metadata(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        stack = ExitStack()
        fields = ('st_mode', 'st_size', 'st_dev', 'st_ino', 'st_mtime_ns',
                  'st_ctime_ns', 'st_nlink')
        def root(st):
            return SimpleNamespace(**{key: getattr(st, key) for key in fields},
                                   st_uid=0, st_gid=0)
        fstat, stat = os.fstat, os.stat
        stack.enter_context(mock.patch.object(offline_state.os, 'fstat', side_effect=lambda *a, **k: root(fstat(*a, **k))))
        stack.enter_context(mock.patch.object(offline_state.os, 'stat', side_effect=lambda *a, **k: root(stat(*a, **k))))
        return stack

    def test_hardlink_size_and_mutations(self):
        state = self.path / 'state.json'
        state.write_bytes(b'original')
        state.chmod(0o600)
        link = self.path.parent / (self.path.name + '-link')
        os.link(state, link)
        try:
            with self.root_metadata(), self.assertRaises(ValueError):
                offline_state.read_bytes(self.fd)
        finally:
            link.unlink()
        with self.root_metadata(), mock.patch.object(offline_state, 'MAX_STATE_BYTES', 2):
            with self.assertRaises(ValueError):
                offline_state.read_bytes(self.fd)
        original_read = os.read
        def mutate(fd, count):
            data = original_read(fd, count)
            if data:
                state.write_bytes(b'changed and longer')
            return data
        with self.root_metadata(), mock.patch.object(offline_state.os, 'read', side_effect=mutate):
            with self.assertRaises(ValueError):
                offline_state.read_bytes(self.fd)
        def replace(fd, count):
            data = original_read(fd, count)
            if data:
                replacement = self.path / 'replacement'
                replacement.write_bytes(b'changed!')
                replacement.chmod(0o600)
                os.replace(replacement, state)
            return data
        with self.root_metadata(), mock.patch.object(offline_state.os, 'read', side_effect=replace):
            with self.assertRaises(ValueError):
                offline_state.read_bytes(self.fd)

    def test_recovery_markers_and_unknown_entries_refused(self):
        for name in ('.frozen-uncertain', '.hop-conntrack.json', 'unexpected', MARKER):
            p = self.path / name
            p.symlink_to('missing')
            with self.assertRaises(ValueError):
                offline_state.snapshot(self.fd)
            p.unlink()

    def test_scandir_rejects_immediately_and_closes(self):
        from types import SimpleNamespace

        class Entries:
            def __init__(self):
                self.reads = 0
                self.closed = False

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.closed = True

            def __iter__(self):
                return self

            def __next__(self):
                self.reads += 1
                if self.reads == 1:
                    return SimpleNamespace(name=LOCK)
                if self.reads == 2:
                    return SimpleNamespace(name='unexpected')
                raise AssertionError('continued after unexpected entry')

        entries = Entries()
        with mock.patch.object(offline_state.os, 'scandir', return_value=entries):
            with self.assertRaisesRegex(ValueError, 'unexpected state'):
                offline_state.snapshot(self.fd)
        self.assertEqual(entries.reads, 2)
        self.assertTrue(entries.closed)

    def test_parallel_scans_ignore_source_offset(self):
        (self.path / 'unexpected').touch()
        os.lseek(self.fd, 1, os.SEEK_SET)
        original_offset = os.lseek(self.fd, 0, os.SEEK_CUR)
        self.assertNotEqual(original_offset, 0)
        barrier = threading.Barrier(2)
        scandir = os.scandir

        def synchronized(fd):
            barrier.wait(timeout=5)
            return scandir(fd)

        def scan():
            with self.assertRaisesRegex(ValueError, 'unexpected state'):
                offline_state.read_bytes(self.fd)

        with mock.patch.object(offline_state.os, 'scandir', side_effect=synchronized):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(scan) for _ in range(2)]
                for future in futures:
                    future.result(timeout=10)
        self.assertEqual(os.lseek(self.fd, 0, os.SEEK_CUR), original_offset)

        (self.path / 'unexpected').unlink()
        with mock.patch.object(offline_state.os, 'scandir', side_effect=synchronized):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(offline_state.read_bytes, self.fd) for _ in range(2)]
                for future in futures:
                    self.assertIsNone(future.result(timeout=10))
        self.assertEqual(os.lseek(self.fd, 0, os.SEEK_CUR), original_offset)

    def test_scan_descriptor_identity_and_cleanup(self):
        from types import SimpleNamespace

        real_fstat = os.fstat
        real_open = os.open
        opened = []

        def capture(*args, **kwargs):
            fd = real_open(*args, **kwargs)
            opened.append(fd)
            return fd

        def wrong_identity(fd):
            st = real_fstat(fd)
            if fd == self.fd:
                return st
            fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
                      'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
            values = {field: getattr(st, field) for field in fields}
            values['st_ino'] += 1
            return SimpleNamespace(**values)

        with (mock.patch.object(offline_state.os, 'open', side_effect=capture),
              mock.patch.object(offline_state.os, 'fstat', side_effect=wrong_identity),
              mock.patch.object(offline_state.os, 'scandir') as scandir):
            with self.assertRaisesRegex(ValueError, 'directory identity'):
                offline_state.read_bytes(self.fd)
            scandir.assert_not_called()
        self.assertEqual(len(opened), 1)
        with self.assertRaises(OSError):
            real_fstat(opened[0])
        real_fstat(self.fd)

    def test_state_symlink_and_unsafe_permissions_refused(self):
        state = self.path / 'state.json'
        state.symlink_to('missing')
        with self.assertRaises(OSError):
            offline_state.snapshot(self.fd)
        state.unlink()
        state.write_text('{}')
        state.chmod(0o644)
        with self.root_metadata(), self.assertRaises(ValueError):
            offline_state.read_bytes(self.fd)


if __name__ == '__main__':
    unittest.main()
