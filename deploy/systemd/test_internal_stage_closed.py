import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import _offline_transaction as transaction

spec = importlib.util.spec_from_file_location('updater_closed', Path(__file__).with_name('update-agent.py'))
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)


class InternalStageClosedTest(unittest.TestCase):
    def test_internal_stages_leave_ordinary_files_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state, binary = root / 'state', root / 'bin'
            state.mkdir()
            binary.mkdir()
            files = {state / 'state.json': b'state', binary / 'agent': b'old',
                     binary / 'candidate': b'new', binary / 'previous': b'preserve'}
            for path, content in files.items():
                path.write_bytes(content)
            def snapshot():
                return {str(p.relative_to(root)): (p.stat().st_mode, p.read_bytes())
                        for p in root.rglob('*') if p.is_file()}
            before = snapshot()
            digest = lambda data: hashlib.sha256(data).hexdigest()
            sfd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
            dfd = os.open(binary, os.O_RDONLY | os.O_DIRECTORY)
            cfd = os.open(binary / 'candidate', os.O_RDONLY)
            try:
                with mock.patch.object(transaction.stopped_guard, 'require_stopped') as guard:
                    with self.assertRaisesRegex(RuntimeError, 'staging disabled'):
                        transaction._stage(sfd, dfd, 'agent', 'previous', cfd, digest(b'old'), digest(b'new'))
                    guard.assert_not_called()
                self.assertEqual(snapshot(), before)
                with mock.patch.object(updater, 'acquire') as acquire:
                    with self.assertRaisesRegex(ValueError, 'staging disabled'):
                        updater._stage(str(binary / 'candidate'), str(binary / 'agent'), str(state), digest(b'new'))
                    acquire.assert_not_called()
                self.assertEqual(snapshot(), before)
            finally:
                os.close(cfd)
                os.close(dfd)
                os.close(sfd)

    def test_invalid_inputs_also_fail_before_validation(self):
        with self.assertRaisesRegex(RuntimeError, 'staging disabled'):
            transaction._stage(-1, -1, None, None, -1, None, None)
        with self.assertRaisesRegex(ValueError, 'staging disabled'):
            updater._stage(None, None, None, None)


if __name__ == '__main__':
    unittest.main()
