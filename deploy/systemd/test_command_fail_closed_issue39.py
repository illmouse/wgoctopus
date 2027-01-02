import fcntl
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import update_lock
from command_supervisor import supervise, WriterAuthority, ValidationAuthority


class LegacyCompositionTests(unittest.TestCase):
    def test_refuses_without_effects_even_with_pending_or_lock_contention(self):
        for pending, contended in ((False, False), (True, False), (False, True)):
            with self.subTest(pending=pending, contended=contended), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'manifest.json').write_bytes(b'unchanged')
                if pending:
                    (root / update_lock.MARKER).write_bytes(b'pending')
                with (root / update_lock.LOCK).open('w') as lock:
                    if contended:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    before = {p.name: p.read_bytes() for p in root.iterdir()}
                    events = []
                    class Writers(WriterAuthority):
                        def stop_all(self): events.append("stop")
                        def start_stable(self, generation): events.append("start")
                    class Validation(ValidationAuthority):
                        def validate_recovery(self, generation): events.append("validate")
                    writers, validation, callback = Writers(), Validation(), Mock()
                    with self.assertRaisesRegex(RuntimeError, 'shared update session required'):
                        supervise(root, root, writers, validation, callback)
                    self.assertEqual({p.name: p.read_bytes() for p in root.iterdir()}, before)
                    self.assertEqual(events, [])
                    callback.assert_not_called()
