import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import durable_state as ds
import test_offline_state


class DurableStateRealTest(unittest.TestCase):
    def test_publication_and_unsafe_rejection(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            state_dir, gens = root / 'state', root / 'generations'
            state_dir.mkdir(mode=0o700)
            gens.mkdir(mode=0o700)
            data = b' { \n  \"key\" : \"secret\"\n}\n'
            state = state_dir / 'state.json'
            state.write_bytes(data)
            state.chmod(0o600)
            # External stopping and trusted executable checks are unavailable here.
            with mock.patch.object(ds.update_lock, 'verify'), mock.patch.object(ds.stopped_guard, 'require_stopped'), mock.patch.object(ds, '_require_trusted_state_check') as check, test_offline_state.OfflineStateTest.root_metadata(self):
                ds.snapshot(state_dir, gens, 'valid')
                self.assertEqual((gens / 'valid/state.json').read_bytes(), data)
                manifest = json.loads((gens / 'valid/manifest.json').read_bytes())
                self.assertEqual(manifest, {'version': 1, 'sha256': hashlib.sha256(data).hexdigest()})
                check.assert_called_once_with(data)
                state.chmod(0o644)
                with mock.patch.object(ds, '_publish', wraps=ds._publish) as publish:
                    with self.assertRaisesRegex(ValueError, 'unsafe state file'):
                        ds.snapshot(state_dir, gens, 'unsafe')
                    publish.assert_not_called()
                self.assertEqual(sorted(p.name for p in gens.iterdir()), ['valid'])
                self.assertEqual(state.read_bytes(), data)
