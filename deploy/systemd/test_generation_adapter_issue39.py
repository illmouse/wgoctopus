import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import update_lock
from generation_adapter import GenerationAdapter
from test_offline_state import OfflineStateTest

OLD = {'release': 'a' * 64, 'state': 'old'}
NEW = {'release': 'b' * 64, 'state': 'new'}


class GenerationAdapterTest(unittest.TestCase):
    def test_prepare_and_sync_real_files(self):
        with tempfile.TemporaryDirectory() as root:
            parent = Path(root)
            (parent / 'old').mkdir(mode=0o700)
            source = parent / 'old' / 'state.json'
            source.write_bytes(b'{"revision": 1}')
            source.chmod(0o600)
            checks = []
            adapter = GenerationAdapter(parent, lambda release, data: checks.append((release, data)))
            with OfflineStateTest().root_metadata(), mock.patch.object(update_lock, 'verify'):
                adapter.prepare(OLD, NEW)
                adapter.sync(NEW)
                with self.assertRaises(FileExistsError):
                    adapter.prepare(OLD, NEW)
            self.assertEqual((parent / 'new' / 'state.json').read_bytes(), source.read_bytes())
            self.assertNotEqual(source.stat().st_ino, (parent / 'new' / 'state.json').stat().st_ino)
            self.assertEqual(checks[0], (OLD['release'], b'{"revision": 1}'))

    def test_unknown_candidate_state_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / 'new').mkdir()
            (Path(root) / 'new' / 'other').touch()
            adapter = GenerationAdapter(root, lambda *_: None)
            with OfflineStateTest().root_metadata(), mock.patch.object(update_lock, 'verify'):
                with self.assertRaises(ValueError):
                    adapter.sync(NEW)


if __name__ == '__main__':
    unittest.main()
