import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import offline_marker as marker
from update_lock import MARKER


class MarkerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.value = {'version': 1, 'a': 'a' * 64, 'b': 'b' * 64,
                      'state': {'present': False, 'sha256': None}}

    def test_strict_marker(self):
        self.assertEqual(json.loads(marker.encode(self.value)), self.value)
        for change in ({'version': True}, {'version': 2}, {'extra': 1},
                       {'a': 'x' * 64}, {'state': {'present': False, 'sha256': 'a' * 64}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                marker.encode(self.value | change)
        with self.assertRaises(ValueError):
            json.loads('{"version":1,"version":1}', object_pairs_hook=marker._object)

    def test_recovery_requires_independent_values_and_unchanged_state(self):
        with mock.patch.object(marker, 'read', return_value=self.value), \
             mock.patch.object(marker, 'snapshot', return_value=self.value['state']) as snap:
            self.assertEqual(marker.verify_recovery(self.fd, 'a' * 64, 'b' * 64), self.value)
            snap.assert_called_with(self.fd, pending=True)
            with self.assertRaises(ValueError):
                marker.verify_recovery(self.fd, 'c' * 64, 'b' * 64)
            snap.return_value = {'present': True, 'sha256': 'c' * 64}
            with self.assertRaises(ValueError):
                marker.verify_recovery(self.fd, 'a' * 64, 'b' * 64)
            snap.side_effect = ValueError('recovery marker')
            with self.assertRaises(ValueError):
                marker.verify_recovery(self.fd, 'a' * 64, 'b' * 64)

    def test_atomic_publish_no_clobber(self):
        marker.publish_bytes(self.fd, MARKER, b'first')
        with self.assertRaises(FileExistsError):
            marker.publish_bytes(self.fd, MARKER, b'second')
        self.assertEqual((self.path / MARKER).read_bytes(), b'first')
        self.assertEqual(set(os.listdir(self.fd)), {MARKER})

    def test_write_and_link_failure(self):
        for operation in ('write', 'link'):
            with self.subTest(operation=operation), mock.patch.object(marker.os, operation, side_effect=OSError('injected')):
                with self.assertRaises(OSError):
                    marker.publish_bytes(self.fd, MARKER, b'data')
            self.assertEqual(os.listdir(self.fd), [])

    def test_read_refuses_symlink(self):
        (self.path / MARKER).symlink_to('missing')
        with self.assertRaises(OSError):
            marker.read(self.fd)


if __name__ == '__main__':
    unittest.main()
