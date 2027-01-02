import fcntl
import os
import tempfile
import threading
import unittest

from local_supervisor import StableLock
from systemd_writer_adapter import SystemdWriters
import transaction_supervisor as tx


class FakeBackend:
    def __init__(self):
        self.control = True
        self.state = {'active_state': 'inactive', 'job': None, 'populated': False}
        self.events = []
        self.fail = None

    def call(self, name):
        self.events.append(name)
        if self.fail == name:
            raise TimeoutError(name)

    def assert_control(self, timeout):
        self.call('control')
        return self.control

    def stop(self, timeout):
        self.call('stop')
        self.state = {'active_state': 'inactive', 'job': None, 'populated': False}

    def inspect(self, timeout):
        self.call('inspect')
        return self.state.copy()

    def start(self, generation, timeout):
        self.call('start')
        self.state = {'active_state': 'active', 'job': None, 'populated': True}
        return generation


class AdapterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.lock = StableLock(self.tmp.name)
        self.lock.__enter__()
        self.addCleanup(self.release)
        self.backend = FakeBackend()
        self.adapter = SystemdWriters(self.lock, self.backend)

    def release(self):
        if self.lock.fd is not None:
            self.lock.__exit__(None, None, None)

    def test_lifecycle_and_recovery(self):
        self.backend.state = {'active_state': 'active', 'job': None, 'populated': True}
        self.adapter.stop_all()
        self.assertEqual(self.adapter.start_stable('A'), 'A')
        with self.assertRaises(RuntimeError):
            self.adapter.start_stable('B')
        self.adapter.stop_all()
        self.assertEqual(self.backend.state['populated'], False)
        self.assertLess(self.backend.events.index('stop'), self.backend.events.index('start'))

    def test_lock_required_and_unlock_detected(self):
        fcntl.flock(self.lock.fd, fcntl.LOCK_UN)
        with self.assertRaises(RuntimeError):
            self.adapter.stop_all()
        self.assertNotIn('stop', self.backend.events)

    def test_uncertain_control_and_jobs_fail_closed(self):
        self.backend.control = False
        with self.assertRaises(RuntimeError):
            self.adapter.stop_all()
        self.backend.control = True
        self.adapter.stop_all()
        for state in [
            {'active_state': 'inactive', 'job': 'restart', 'populated': False},
            {'active_state': 'inactive', 'job': None, 'populated': True},
            {'active_state': 'activating', 'job': None, 'populated': False},
            {'active_state': 'inactive', 'job': None, 'populated': 0},
            {'active_state': 'inactive', 'job': None},
        ]:
            self.backend.state = state
            with self.assertRaises(RuntimeError):
                self.adapter.start_stable('A')
            self.backend.state = {'active_state': 'inactive', 'job': None, 'populated': False}
            self.adapter.stop_all()
        self.assertNotIn('start', self.backend.events)

    def test_backend_failures_consume_fence(self):
        for method in ('control', 'stop', 'inspect'):
            self.backend.fail = method
            with self.assertRaises(TimeoutError):
                self.adapter.stop_all()
            self.backend.fail = None
            with self.assertRaises(RuntimeError):
                self.adapter.start_stable('A')
        self.adapter.stop_all()
        self.backend.fail = 'start'
        with self.assertRaises(TimeoutError):
            self.adapter.start_stable('A')
        self.backend.fail = None
        with self.assertRaises(RuntimeError):
            self.adapter.start_stable('A')

    def test_supervisor_integration_and_unsupported_update(self):
        self.release()
        store = tx.ManifestStore(self.tmp.name)
        generation = {'release': 'a' * 64, 'state': 'a'}
        store.write(tx.stable(generation))
        supervisor = tx.Supervisor(self.lock, store, self.adapter, lambda *args: self.fail('prepare'), lambda generation: None)
        def session(update):
            self.assertTrue(self.backend.state['populated'])
            with self.assertRaises(tx.UnsupportedUpdate):
                update(generation)
        supervisor.run(session)
        self.assertFalse(self.backend.state['populated'])

    def test_supervisor_failure_retains_real_lock_without_second_stop(self):
        self.release()
        store = tx.ManifestStore(self.tmp.name)
        generation = {'release': 'a' * 64, 'state': 'a'}
        store.write(tx.stable(generation))
        supervisor = tx.Supervisor(self.lock, store, self.adapter, lambda *args: None, lambda _: None)
        self.backend.fail = 'stop'
        with self.assertRaises(TimeoutError):
            supervisor.run(lambda _: self.fail('callback'))
        self.assertIsNotNone(self.lock.fd)
        self.assertEqual(self.backend.events.count('stop'), 1)
        with self.assertRaises(RuntimeError):
            supervisor.run(lambda _: None)
        contender = StableLock(self.tmp.name)
        with self.assertRaises(BlockingIOError):
            contender.__enter__()

    def test_fence_does_not_survive_lock_reacquisition(self):
        self.adapter.stop_all()
        self.release()
        self.lock.__enter__()
        with self.assertRaises(RuntimeError):
            self.adapter.start_stable('A')
        self.assertNotIn('start', self.backend.events)

    def test_concurrent_start_stop_and_session_release(self):
        self.adapter.stop_all()
        entered, resume, stop_done, release_done = (threading.Event() for _ in range(4))
        original = self.backend.start
        errors = []
        def start(generation, timeout):
            entered.set()
            if not resume.wait(2):
                raise TimeoutError('test barrier')
            return original(generation, timeout)
        self.backend.start = start
        def run(fn):
            try:
                fn()
            except BaseException as exc:
                errors.append(exc)
        first = threading.Thread(target=run, args=(lambda: self.adapter.start_stable('A'),))
        first.start()
        self.assertTrue(entered.wait(2))
        second = threading.Thread(target=run, args=(lambda: (self.adapter.stop_all(), stop_done.set()),))
        third = threading.Thread(target=run, args=(lambda: (self.release(), release_done.set()),))
        second.start()
        self.assertFalse(stop_done.wait(0.05))
        resume.set()
        first.join(2)
        second.join(2)
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertTrue(stop_done.is_set())
        third.start()
        third.join(2)
        self.assertTrue(release_done.is_set())
        self.assertEqual(errors, [])
        self.assertLess(self.backend.events.index('start'), len(self.backend.events) - 1 - self.backend.events[::-1].index('stop'))

    def test_session_release_waits_for_start(self):
        self.adapter.stop_all()
        entered, resume, attempted, released = (threading.Event() for _ in range(4))
        errors = []
        original = self.backend.start
        def start(generation, timeout):
            entered.set()
            if not resume.wait(2):
                raise TimeoutError('test barrier')
            return original(generation, timeout)
        self.backend.start = start
        def run_start():
            try:
                self.adapter.start_stable('A')
            except BaseException as exc:
                errors.append(exc)
        def release():
            attempted.set()
            self.release()
            released.set()
        first = threading.Thread(target=run_start)
        second = threading.Thread(target=release)
        first.start()
        self.assertTrue(entered.wait(2))
        second.start()
        self.assertTrue(attempted.wait(2))
        self.assertFalse(released.wait(0.05))
        resume.set()
        first.join(2)
        second.join(2)
        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertTrue(released.is_set())
        self.assertEqual(errors, [])

    def test_ambiguous_start_consumes_fence(self):
        self.adapter.stop_all()
        def ambiguous(generation, timeout):
            self.backend.state = {'active_state': 'active', 'job': None, 'populated': True}
            raise TimeoutError('unknown start result')
        self.backend.start = ambiguous
        with self.assertRaises(TimeoutError):
            self.adapter.start_stable('A')
        with self.assertRaises(RuntimeError):
            self.adapter.start_stable('B')

    def test_other_adapter_invalidates_fence(self):
        other = SystemdWriters(self.lock, self.backend)
        self.adapter.stop_all()
        other.stop_all()
        with self.assertRaises(RuntimeError):
            self.adapter.start_stable('A')
        with self.assertRaises(RuntimeError):
            other.start_stable('B')
        self.assertNotIn('start', self.backend.events)

    def test_authority_lost_after_start_consumes_fence(self):
        self.adapter.stop_all()
        original = self.backend.start
        def start(generation, timeout):
            result = original(generation, timeout)
            self.backend.control = False
            return result
        self.backend.start = start
        with self.assertRaises(RuntimeError):
            self.adapter.start_stable('A')
        self.backend.control = True
        with self.assertRaises(RuntimeError):
            self.adapter.start_stable('B')

    def test_start_rechecks_control(self):
        self.adapter.stop_all()
        self.backend.control = False
        with self.assertRaises(RuntimeError):
            self.adapter.start_stable('A')
        self.assertNotIn('start', self.backend.events)


if __name__ == '__main__':
    unittest.main()
