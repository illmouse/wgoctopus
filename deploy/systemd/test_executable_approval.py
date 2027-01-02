import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import executable_approval as approval


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'checker'
        self.path.write_bytes(b'synthetic executable A')
        self.fd = os.open(self.path, os.O_RDONLY)
        self.addCleanup(os.close, self.fd)
        self.digest = hashlib.sha256(b'synthetic executable A').hexdigest()
        self.allowlist = {self.digest: 'synthetic-check-state-v1'}

    def verify(self, identity='synthetic-check-state-v1', allowlist=None):
        return approval.verify(self.fd, identity, self.allowlist if allowlist is None else allowlist)

    def test_exact_pair(self):
        self.assertEqual(self.verify(), self.digest)
        for identity in ('synthetic-check-state-v2', 'synthetic-check-state-v1 ', ''):
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                self.verify(identity)
        with self.assertRaises(ValueError):
            self.verify(allowlist={'0' * 64: 'synthetic-check-state-v1'})
        with self.assertRaises(ValueError):
            self.verify(allowlist={self.digest.upper(): 'synthetic-check-state-v1'})

    def test_path_replacement_does_not_change_open_fd(self):
        replacement = self.path.with_name('replacement')
        replacement.write_bytes(b'synthetic executable B')
        os.replace(replacement, self.path)
        self.assertEqual(self.verify(), self.digest)
        fd = os.open(self.path, os.O_RDONLY)
        try:
            with self.assertRaises(ValueError):
                approval.verify(fd, 'synthetic-check-state-v1', self.allowlist)
        finally:
            os.close(fd)

    def test_inode_modification_and_apply_fail_closed(self):
        self.verify()
        self.path.write_bytes(b'synthetic executable B')
        with self.assertRaises(ValueError):
            self.verify()
        with self.assertRaisesRegex(RuntimeError, 'immutability'):
            approval.apply(self.fd, b'synthetic state')

    def test_apply_rejects_successfully_verified_unchanged_inode(self):
        before = os.fstat(self.fd)
        contents = self.path.read_bytes()
        entries = set(self.path.parent.iterdir())
        self.assertEqual(self.verify(), self.digest)
        verified = os.fstat(self.fd)
        self.assertEqual(before, verified)
        with (mock.patch.object(subprocess, 'Popen', side_effect=AssertionError('execution')),
              mock.patch.object(os, 'system', side_effect=AssertionError('execution')),
              mock.patch.object(os, 'execve', side_effect=AssertionError('execution')),
              mock.patch.object(os, 'write', side_effect=AssertionError('write')),
              mock.patch('builtins.open', side_effect=AssertionError('open')),
              mock.patch.object(os, 'open', side_effect=AssertionError('open'))):
            with self.assertRaisesRegex(RuntimeError, 'immutability'):
                approval.apply(self.fd, b'synthetic state')
        self.assertEqual(verified, os.fstat(self.fd))
        self.assertEqual(contents, self.path.read_bytes())
        self.assertEqual(entries, set(self.path.parent.iterdir()))

    def test_change_during_hashing_is_rejected(self):
        original = os.pread
        def mutate(fd, count, offset):
            result = original(fd, count, offset)
            self.path.write_bytes(b'modified inode with different length')
            return result
        with mock.patch.object(approval.os, 'pread', side_effect=mutate):
            with self.assertRaisesRegex(ValueError, 'changed'):
                self.verify()

    def test_observed_digest_is_not_authority(self):
        self.path.write_bytes(b'synthetic executable B')
        observed = hashlib.sha256(b'synthetic executable B').hexdigest()
        self.assertNotEqual(observed, self.digest)
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
