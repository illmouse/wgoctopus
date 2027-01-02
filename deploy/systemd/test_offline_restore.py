import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import _offline_transaction as tx
from test_offline_transaction import digest


class RestoreTest(unittest.TestCase):
    def test_restore_fails_without_modifying_evidence(self):
        with tempfile.TemporaryDirectory() as root:
            state = Path(root) / 'state'
            binaries = Path(root) / 'bin'
            state.mkdir()
            binaries.mkdir()
            for path, data in ((state / 'state.json', b'incompatible state'),
                               (state / 'marker', b'evidence'),
                               (binaries / 'agent', b'B'),
                               (binaries / 'previous', b'A')):
                path.write_bytes(data)
            before = {p.relative_to(root): p.read_bytes()
                      for p in Path(root).rglob('*') if p.is_file()}
            sfd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
            dfd = os.open(binaries, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with mock.patch.object(tx.offline_previous, 'save') as save, mock.patch.object(tx.os, 'replace') as replace, mock.patch.object(tx.offline_marker, 'verify_recovery') as verify:
                    with self.assertRaisesRegex(RuntimeError, 'trusted old-release state validation unavailable'):
                        tx._restore_previous(sfd, dfd, 'agent', 'previous',
                                             digest(b'A'), digest(b'B'), digest(b'B'))
                    save.assert_not_called()
                    replace.assert_not_called()
                    verify.assert_not_called()
            finally:
                os.close(sfd)
                os.close(dfd)
            after = {p.relative_to(root): p.read_bytes()
                     for p in Path(root).rglob('*') if p.is_file()}
            self.assertEqual(before, after)

    def test_no_argument_or_injected_validator_can_enable_restore(self):
        with self.assertRaisesRegex(RuntimeError, 'restore disabled'):
            tx._restore_previous(None, None, None, None, None, None, None)
        with self.assertRaises(TypeError):
            tx._restore_previous(None, None, None, None, None, None, None,
                                 validator=lambda *args: True)


if __name__ == '__main__':
    unittest.main()
