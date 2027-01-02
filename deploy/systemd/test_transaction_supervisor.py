import os
import tempfile
import unittest
from unittest import mock
import transaction_supervisor as tx

A = {'release': 'a' * 64, 'state': 'old'}
B = {'release': 'b' * 64, 'state': 'new'}


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = tx.ManifestStore(self.tmp.name)
        self.store.write(tx.stable(A))
        self.processes = mock.Mock()
        self.handle = self.processes.start_trial.return_value
        self.prepare = mock.Mock()
        self.validation = mock.Mock()
        self.supervisor = tx._Coordinator(self.store, self.processes, self.prepare, self.validation)

    def test_missing_validation_blocks_all_entry_paths(self):
        path = os.path.join(self.tmp.name, 'manifest.json')
        for record in (tx.stable(A), tx.trial(A, B)):
            for authority in (None, object()):
                for entry in ('recover', 'update', 'run'):
                    with self.subTest(record=record, authority=authority, entry=entry):
                        self.store.write(record)
                        with open(path, 'rb') as f:
                            before = f.read()
                        self.processes.reset_mock()
                        self.prepare.reset_mock()
                        core = tx._Coordinator(self.store, self.processes, self.prepare, authority)
                        supervisor = tx.Supervisor(mock.MagicMock(), self.store, self.processes, self.prepare, authority)
                        with self.assertRaisesRegex(RuntimeError, 'trusted validation'):
                            if entry == 'recover':
                                core.recover()
                            elif entry == 'update':
                                core.update(B)
                            else:
                                supervisor.run(mock.Mock())
                        with open(path, 'rb') as f:
                            self.assertEqual(f.read(), before)
                        self.processes.start_stable.assert_not_called()
                        self.processes.start_trial.assert_not_called()
                        self.prepare.assert_not_called()

    def test_rollback_validation_failure_preserves_trial_bytes(self):
        self.handle.check_ready.side_effect = RuntimeError('trial failed')
        marker = []
        def validate(generation):
            self.assertEqual(generation, A)
            self.assertEqual(self.processes.stop_all.call_count, 2)
            with open(os.path.join(self.tmp.name, 'manifest.json'), 'rb') as f:
                marker.append(f.read())
            raise ValueError('untrusted previous')
        self.validation.side_effect = validate
        with self.assertRaisesRegex(ValueError, 'untrusted previous'):
            self.supervisor.update(B)
        with open(os.path.join(self.tmp.name, 'manifest.json'), 'rb') as f:
            self.assertEqual(f.read(), marker[0])
        self.assertEqual(self.store.read(), tx.trial(A, B))
        self.processes.start_stable.assert_not_called()
        self.handle.allow_mutations.assert_not_called()

    def test_success_commits_before_opening_barrier(self):
        self.handle.allow_mutations.side_effect = lambda: self.assertEqual(self.store.read(), tx.stable(B))
        self.assertTrue(self.supervisor.update(B))
        self.processes.stop_all.assert_called_once()
        self.prepare.assert_called_once_with(A, B)
        self.handle.check_ready.assert_called_once()
        self.handle.allow_mutations.assert_called_once()

    def test_failed_trial_stops_before_rollback(self):
        self.handle.check_ready.side_effect = RuntimeError('failed')
        self.assertFalse(self.supervisor.update(B))
        self.assertEqual(self.processes.stop_all.call_count, 2)
        self.processes.start_stable.assert_called_once_with(A)
        self.validation.assert_called_once_with(A)
        self.handle.allow_mutations.assert_not_called()
        self.assertEqual(self.store.read(), tx.stable(A))

    def test_stop_failure_never_prepares_or_starts(self):
        self.processes.stop_all.side_effect = RuntimeError('still running')
        with self.assertRaises(RuntimeError): self.supervisor.update(B)
        self.prepare.assert_not_called()
        self.processes.start_trial.assert_not_called()
        self.assertEqual(self.store.read(), tx.stable(A))

    def test_recover_trial_and_committed(self):
        self.store.write(tx.trial(A, B))
        self.supervisor.recover()
        self.processes.start_stable.assert_called_with(A)
        self.assertEqual(self.store.read(), tx.stable(A))
        self.store.write(tx.stable(B))
        self.supervisor.recover()
        self.processes.start_stable.assert_called_with(B)

    def test_ambiguous_commit_never_opens_or_rolls_back(self):
        real_write = self.store.write
        def write(value):
            real_write(value)
            if value == tx.stable(B): raise OSError('injected after rename')
        with mock.patch.object(self.store, 'write', side_effect=write):
            with self.assertRaises(OSError): self.supervisor.update(B)
        self.handle.allow_mutations.assert_not_called()
        self.processes.start_stable.assert_not_called()
        self.assertEqual(self.store.read(), tx.stable(B))
        self.supervisor.recover()
        self.processes.start_stable.assert_called_once_with(B)

    def test_failed_rollback_stop_keeps_trial_marker(self):
        self.handle.check_ready.side_effect = RuntimeError('failed')
        self.processes.stop_all.side_effect = [None, RuntimeError('still running')]
        with self.assertRaises(RuntimeError): self.supervisor.update(B)
        self.assertEqual(self.store.read(), tx.trial(A, B))
        self.processes.start_stable.assert_not_called()

    def test_manifest_fsync_failures(self):
        real_fsync = os.fsync
        for failing_call in (1, 2):
            calls = 0
            def fsync(fd):
                nonlocal calls
                calls += 1
                if calls == failing_call: raise OSError('injected fsync')
                return real_fsync(fd)
            self.store.write(tx.stable(A))
            with mock.patch.object(tx.os, 'fsync', side_effect=fsync):
                with self.assertRaises(OSError): self.store.write(tx.stable(B))
            self.assertEqual(self.store.read(), tx.stable(A if failing_call == 1 else B))

    def test_sync_and_identity_failure_roll_back(self):
        for method in ('sync_candidate_state', 'validate_for_commit'):
            with self.subTest(method=method):
                self.store.write(tx.stable(A))
                self.processes.reset_mock()
                getattr(self.handle, method).side_effect = RuntimeError(method)
                self.assertFalse(self.supervisor.update(B))
                self.assertEqual(self.store.read(), tx.stable(A))
                self.handle.allow_mutations.assert_not_called()
                getattr(self.handle, method).side_effect = None

    def test_order_and_death_after_validation(self):
        events = []
        self.handle.check_ready.side_effect = lambda: events.append('ready')
        self.handle.sync_candidate_state.side_effect = lambda: events.append('sync')
        self.handle.validate_for_commit.side_effect = lambda: events.append('validate')
        real_write = self.store.write
        def write(value):
            if value == tx.stable(B):
                events.append('commit')
                self.handle.allow_mutations.side_effect = RuntimeError('trial died')
            real_write(value)
        with mock.patch.object(self.store, 'write', side_effect=write):
            with self.assertRaises(RuntimeError):
                self.supervisor.update(B)
        self.assertEqual(events, ['ready', 'sync', 'validate', 'commit'])
        self.assertEqual(self.store.read(), tx.stable(B))
        self.supervisor.recover()
        self.processes.start_stable.assert_called_once_with(B)

    def test_publication_failures_and_crashes_recover(self):
        # Inject before rename, at directory fsync, and immediately after durable
        # publication, for trial, rollback, commit, and recovery publication.
        class Crash(BaseException):
            pass

        for phase in ('trial', 'rollback', 'commit', 'recovery'):
            for point in ('file_fsync', 'dir_fsync', 'after_write'):
                for error in (OSError, Crash):
                    with self.subTest(phase=phase, point=point, error=error):
                        self.store.write(tx.stable(A))
                        self.processes.reset_mock()
                        self.handle.check_ready.side_effect = None
                        if phase == 'rollback':
                            self.handle.check_ready.side_effect = RuntimeError('trial failed')
                        if phase == 'recovery':
                            self.store.write(tx.trial(A, B))
                        target = {'trial': tx.trial(A, B), 'rollback': tx.stable(A),
                                  'commit': tx.stable(B), 'recovery': tx.stable(A)}[phase]
                        real_write = self.store.write
                        real_fsync = os.fsync
                        def write(value):
                            if value != target:
                                return real_write(value)
                            if point == 'after_write':
                                real_write(value)
                                raise error('injected')
                            calls = 0
                            def fsync(fd):
                                nonlocal calls
                                calls += 1
                                if calls == (1 if point == 'file_fsync' else 2):
                                    raise error('injected')
                                return real_fsync(fd)
                            with mock.patch.object(tx.os, 'fsync', side_effect=fsync):
                                return real_write(value)
                        with mock.patch.object(self.store, 'write', side_effect=write):
                            with self.assertRaises(error):
                                if phase == 'recovery':
                                    self.supervisor.recover()
                                else:
                                    self.supervisor.update(B)
                        self.handle.allow_mutations.assert_not_called()
                        self.processes.start_stable.assert_not_called()
                        observed = self.store.read()
                        expected = B if phase == 'commit' and point != 'file_fsync' else A
                        if observed['phase'] == 'trial':
                            self.assertEqual(observed, tx.trial(A, B))
                        else:
                            self.assertEqual(observed, tx.stable(expected))
                        self.handle.check_ready.side_effect = None
                        self.supervisor.recover()
                        self.assertEqual(self.store.read(), tx.stable(expected))
                        self.processes.start_stable.assert_called_once_with(expected)

    def test_bad_marker_fails_closed(self):
        with open(os.path.join(self.tmp.name, 'manifest.json'), 'w') as f:
            f.write('{"version":1,"version":1}')
        with self.assertRaises(ValueError): self.supervisor.recover()
        self.processes.start_stable.assert_not_called()

    def test_trial_rejects_same_state(self):
        with self.assertRaises(ValueError): self.supervisor.update({'release': B['release'], 'state': A['state']})
        self.processes.stop_all.assert_not_called()


class EntrypointTest(unittest.TestCase):
    def test_recovery_precedes_callback_under_lock_and_closes(self):
        events = []
        class Lock:
            def __enter__(self): events.append('lock')
            def __exit__(self, *args): events.append('unlock')
        store = mock.Mock()
        store.read.return_value = tx.stable(A)
        store.write.side_effect = lambda value: events.append('publish')
        processes = mock.Mock()
        processes.stop_all.side_effect = lambda: events.append('stop')
        processes.start_stable.side_effect = lambda value: events.append('start')
        entry = tx.Supervisor(Lock(), store, processes, mock.Mock(), mock.Mock())
        saved = []
        entry.run(lambda update: (events.append('callback'), saved.append(update)))
        self.assertEqual(events, ['lock', 'stop', 'publish', 'start', 'callback', 'stop', 'unlock'])
        with self.assertRaises(RuntimeError): saved[0](B)

    def test_stable_recovery_fsync_failure_blocks_start_and_retries(self):
        for failure in (1, 2):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                store = tx.ManifestStore(directory)
                store.write(tx.stable(A))
                processes = mock.Mock()
                entry = tx.Supervisor(mock.MagicMock(), store, processes, mock.Mock(), mock.Mock())
                callback = mock.Mock()
                fsync = os.fsync
                calls = 0
                def fail(fd):
                    nonlocal calls
                    calls += 1
                    if calls == failure: raise OSError('fsync failure')
                    return fsync(fd)
                with mock.patch.object(tx.os, 'fsync', side_effect=fail):
                    with self.assertRaises(OSError): entry.run(callback)
                callback.assert_not_called()
                processes.start_stable.assert_not_called()
                with self.assertRaises(RuntimeError): entry.run(callback)
                processes.start_stable.assert_not_called()
                callback.assert_not_called()

    def test_update_error_poisoned_even_if_callback_catches_it(self):
        store = mock.Mock()
        store.read.return_value = tx.stable(A)
        processes = mock.Mock()
        entry = tx.Supervisor(mock.MagicMock(), store, processes, mock.Mock(side_effect=OSError('failure')), mock.Mock())
        def callback(update):
            with self.assertRaises(OSError): update(B)
            with self.assertRaises(RuntimeError): update(B)
        with self.assertRaises(RuntimeError): entry.run(callback)
        with self.assertRaises(RuntimeError): entry.run(callback)
        self.assertEqual(processes.stop_all.call_count, 2)
        processes.start_trial.assert_not_called()


if __name__ == '__main__':
    unittest.main()
