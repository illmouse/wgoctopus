import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import trusted_state_check as checker


class TrustedStateCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.binary = Path(self.tmp.name) / 'agent'
        self.binary.write_bytes(b'original executable bytes')
        self.binary.chmod(0o755)
        self.fd = os.open(self.binary, os.O_RDONLY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.fd)
        self.digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()

    def trusted_metadata(self):
        real_fstat = os.fstat

        def fstat(fd):
            st = real_fstat(fd)
            if fd != self.fd:
                return st
            class Metadata:
                def __getattr__(self, name):
                    return getattr(st, name)
            result = Metadata()
            result.st_uid = result.st_gid = 0
            return result
        return mock.patch.object(checker.os, 'fstat', side_effect=fstat)

    def test_digest_reads_pinned_fd_after_path_replacement(self):
        self.binary.rename(self.binary.with_name('original'))
        self.binary.write_bytes(b'replacement executable bytes')
        with self.trusted_metadata():
            _, digest = checker._digest(self.fd)
            self.assertEqual(digest, self.digest)
            replacement = hashlib.sha256(self.binary.read_bytes()).hexdigest()
            self.assertNotEqual(digest, replacement)
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                checker.validate(self.fd, replacement, b'secret')
            with self.assertRaisesRegex(ValueError, 'contract identity required'):
                checker.validate(self.fd, self.digest, b'secret')

    def test_executable_mutation_and_bad_metadata_rejected(self):
        with self.trusted_metadata():
            self.binary.write_bytes(b'modified executable')
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                checker.validate(self.fd, self.digest, b'secret')
            self.binary.chmod(0o777)
            with self.assertRaisesRegex(ValueError, 'unsafe trusted executable'):
                checker._digest(self.fd)

    def test_never_spawns_or_writes_secret_even_with_matching_digest(self):
        with self.trusted_metadata(), mock.patch.object(subprocess, 'Popen') as spawn, mock.patch.object(tempfile, 'TemporaryDirectory') as temporary, mock.patch.object(os, 'write') as write:
            for data in (b'secret', None):
                with self.subTest(data=data), self.assertRaisesRegex(RuntimeError, 'unsupported trusted contract identity'):
                    checker.validate(self.fd, self.digest, data, timeout=0.1, contract_identity='unverified')
            spawn.assert_not_called()
            temporary.assert_not_called()
            write.assert_not_called()

    def test_invalid_inputs_rejected_before_fd_access(self):
        with self.assertRaisesRegex(ValueError, 'invalid executable digest'):
            checker.validate(-1, 'bad', b'')
        with self.assertRaisesRegex(ValueError, 'invalid state bytes'):
            checker.validate(-1, '0' * 64, 'not bytes')


if __name__ == '__main__':
    unittest.main()
