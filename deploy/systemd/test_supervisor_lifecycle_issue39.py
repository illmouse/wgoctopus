import threading
import unittest
from unittest import mock

import transaction_supervisor as tx

A = {'release': 'a' * 64, 'state': 'a'}
B = {'release': 'b' * 64, 'state': 'b'}


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        self.store = mock.Mock()
        self.store.read.return_value = tx.stable(A)
        self.processes = mock.Mock()
        self.entry = tx.Supervisor(mock.MagicMock(), self.store, self.processes, mock.Mock(), mock.Mock())

    def instrument_lifecycle(self, thread_name):
        # A failed nonblocking acquire proves the mutex is held by another thread.
        lock = self.entry._lifecycle
        contended = threading.Event()

        class InstrumentedLock:
            def __enter__(self):
                if threading.current_thread().name == thread_name:
                    if not lock.acquire(blocking=False):
                        contended.set()
                        lock.acquire()
                else:
                    lock.acquire()
                return self

            def __exit__(self, *args):
                lock.release()

        self.entry._lifecycle = InstrumentedLock()
        return contended

    def start_thread(self, name, target, threads, errors):
        def capture():
            try:
                target()
            except BaseException as exc:
                errors.append(exc)
        thread = threading.Thread(name=name, target=capture, daemon=True)
        threads.append(thread)
        thread.start()

    def finish_threads(self, release, threads, errors):
        release.set()
        for thread in threads:
            thread.join(2)
        self.assertFalse([thread.name for thread in threads if thread.is_alive()])
        self.assertEqual(errors, [])

    def test_updates_serialize_and_close_waits(self):
        entered, release = threading.Event(), threading.Event()
        contended = self.instrument_lifecycle('second-update')
        calls, threads, errors = [], [], []
        def core(candidate):
            calls.append(candidate)
            if len(calls) == 1:
                entered.set()
                if not release.wait(5):
                    raise TimeoutError('test barrier')
            return True
        self.entry._core.update = core
        def callback(update):
            try:
                self.start_thread('first-update', lambda: update(A), threads, errors)
                self.assertTrue(entered.wait(2))
                self.start_thread('second-update', lambda: update(B), threads, errors)
                self.assertTrue(contended.wait(2), 'second update did not contend on mutex')
                self.assertEqual(calls, [A])
            finally:
                self.finish_threads(release, threads, errors)
        supervisor_threads, supervisor_errors = [], []
        try:
            self.start_thread('supervisor-run', lambda: self.entry.run(callback),
                              supervisor_threads, supervisor_errors)
            supervisor_threads[0].join(8)
        finally:
            self.finish_threads(release, supervisor_threads, supervisor_errors)
        self.assertEqual(calls, [A, B])

    def test_closure_waits_for_inflight_update_and_rejects_late_call(self):
        entered, release = threading.Event(), threading.Event()
        contended = self.instrument_lifecycle('supervisor-run')
        saved, threads, errors = [], [], []
        def core(candidate):
            entered.set()
            if not release.wait(5):
                raise TimeoutError('test barrier')
            return True
        self.entry._core.update = core
        def callback(update):
            saved.append(update)
            self.start_thread('inflight-update', lambda: update(B), threads, errors)
            self.assertTrue(entered.wait(2))
        try:
            self.start_thread('supervisor-run', lambda: self.entry.run(callback), threads, errors)
            self.assertTrue(contended.wait(2), 'close did not contend on mutex')
            self.assertEqual(self.processes.stop_all.call_count, 1)
        finally:
            self.finish_threads(release, threads, errors)
        self.assertEqual(self.processes.stop_all.call_count, 2)
        with self.assertRaises(RuntimeError):
            saved[0](B)

    def test_nested_run_and_reentrant_update_fail_fast(self):
        def callback(update):
            with self.assertRaises(RuntimeError):
                self.entry.run(lambda _: None)
            def core(candidate):
                with self.assertRaises(RuntimeError):
                    update(candidate)
                return True
            self.entry._core.update = core
            self.assertTrue(update(B))
        self.entry.run(callback)

    def test_final_stop_failure_poisoned_without_retry(self):
        self.processes.stop_all.side_effect = [None, OSError('uncertain')]
        with self.assertRaises(OSError):
            self.entry.run(lambda _: None)
        with self.assertRaises(RuntimeError):
            self.entry.run(lambda _: None)
        self.assertEqual(self.processes.stop_all.call_count, 2)

class LockFailureTest(unittest.TestCase):
    def make_entry(self, lock):
        store = mock.Mock()
        store.read.return_value = tx.stable(A)
        processes = mock.Mock()
        return tx.Supervisor(lock, store, processes, mock.Mock(), mock.Mock()), processes

    def test_enter_and_exit_failure_poison(self):
        for method in ('__enter__', '__exit__'):
            with self.subTest(method=method):
                lock = mock.MagicMock()
                getattr(lock, method).side_effect = OSError(method)
                entry, _ = self.make_entry(lock)
                with self.assertRaisesRegex(OSError, method):
                    entry.run(lambda _: None)
                with self.assertRaisesRegex(RuntimeError, 'poisoned'):
                    entry.run(lambda _: None)
                self.assertEqual(lock.__enter__.call_count, 1)

    def test_truthy_exit_never_suppresses_failures(self):
        for phase in ('recovery', 'callback', 'update', 'shutdown'):
            with self.subTest(phase=phase):
                lock = mock.MagicMock()
                lock.__exit__.return_value = True
                entry, processes = self.make_entry(lock)
                failure = OSError(phase)
                if phase == 'recovery':
                    entry._core.recover = mock.Mock(side_effect=failure)
                if phase == 'update':
                    entry._core.update = mock.Mock(side_effect=failure)
                if phase == 'shutdown':
                    processes.stop_all.side_effect = [None, failure]
                def callback(update):
                    if phase == 'callback':
                        raise failure
                    if phase == 'update':
                        update(B)
                with self.assertRaises(OSError) as caught:
                    entry.run(callback)
                self.assertIs(caught.exception, failure)
                self.assertIs(lock.__exit__.call_args.args[1], failure)
                with self.assertRaisesRegex(RuntimeError, 'poisoned'):
                    entry.run(lambda _: None)

    def test_callback_exception_retains_stable_lock_and_poisons(self):
        import tempfile
        from local_supervisor import StableLock
        with tempfile.TemporaryDirectory() as directory:
            lock = StableLock(directory)
            entry, _ = self.make_entry(lock)
            try:
                with self.assertRaisesRegex(ValueError, 'callback'):
                    entry.run(lambda _: (_ for _ in ()).throw(ValueError('callback')))
                self.assertIsNotNone(lock.fd)
                with self.assertRaisesRegex(RuntimeError, 'poisoned'):
                    entry.run(lambda _: None)
            finally:
                if lock.fd is not None:
                    import os
                    os.close(lock.fd)
                    lock.fd = None
