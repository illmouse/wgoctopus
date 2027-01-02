import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import offline_state
import update_lock
from command_supervisor import GenerationStateValidation
from local_supervisor import StableLock
from test_offline_state import OfflineStateTest
from transaction_supervisor import ManifestStore, Supervisor, stable, trial


OLD = {'release': 'a' * 64, 'state': 'old'}
NEW = {'release': 'b' * 64, 'state': 'new'}


class RecoveryIntegration(unittest.TestCase):
    def test_selected_bytes_before_publication_and_start(self):
        for phase in ('stable', 'trial'):
            for data in (None, b'', b' {\n  \"revision\": 1 }\n'):
                for failure in ('none', 'reject', 'bad_result', 'fence'):
                    with self.subTest(phase=phase, data=data, failure=failure):
                        self.exercise(phase, data, failure)

    def exercise(self, phase, data, failure):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            states, manifests, locks = (root / name for name in ('states', 'manifests', 'locks'))
            for directory in (states, manifests, locks, states / 'old', states / 'new'):
                directory.mkdir(mode=0o700)
            if data is not None:
                path = states / 'old' / 'state.json'
                path.write_bytes(data)
                path.chmod(0o600)
            other = states / 'new' / 'state.json'
            other.write_bytes(b'wrong generation')
            other.chmod(0o600)
            store = ManifestStore(manifests)
            original = stable(OLD) if phase == 'stable' else trial(OLD, NEW)
            store.write(original)
            original_bytes = (manifests / 'manifest.json').read_bytes()
            events = []

            class Writers:
                def stop_all(self):
                    events.append('fence')
                    if failure == 'fence':
                        raise RuntimeError('fence failed')

                def start_stable(self, generation):
                    events.append('start')
                    self_test.assertEqual(generation, OLD)
                    self_test.assertEqual(store.read(), stable(OLD))

            self_test = self
            def checker(release, snapshot):
                events.append('check')
                self.assertEqual((release, snapshot), (OLD['release'], data))
                self.assertEqual((manifests / 'manifest.json').read_bytes(), original_bytes)
                if failure == 'reject':
                    raise ValueError('rejected')
                if failure == 'bad_result':
                    return False

            validation = GenerationStateValidation(states, checker)
            # Unprivileged fixtures cannot meet the root-ownership policy.
            def validate(generation):
                with OfflineStateTest().root_metadata(), mock.patch.object(update_lock, 'verify', return_value=None):
                    validation.validate_recovery(generation)

            supervisor = Supervisor(StableLock(locks), store, Writers(), None, validate)
            with mock.patch.object(update_lock, 'verify', wraps=update_lock.verify):
                if failure == 'none':
                    supervisor.run(lambda _: events.append('session'))
                    self.assertEqual(events, ['fence', 'check', 'start', 'session', 'fence'])
                    self.assertEqual(store.read(), stable(OLD))
                else:
                    with self.assertRaises((ValueError, RuntimeError)):
                        supervisor.run(lambda _: self.fail('unexpected session'))
                    self.assertEqual((manifests / 'manifest.json').read_bytes(), original_bytes)
                    self.assertEqual(events, ['fence'] if failure == 'fence' else ['fence', 'check'])
                    if supervisor._lock.fd is not None:
                        os.close(supervisor._lock.fd)


if __name__ == '__main__':
    unittest.main()
