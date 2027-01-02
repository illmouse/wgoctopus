"""Test-only lifecycle model; its doubles are not production authorities."""
import os
import tempfile
import threading
import unittest
from unittest.mock import patch

import update_lock


class ModelOwner:
    # This model intentionally has no production entry point or backend.
    def __init__(self, state, backend):
        self.sfd, self.fd = update_lock.acquire(state)
        self.backend = backend
        self.guard = threading.Lock()
        self.state = 'locked'

    def check(self):
        if self.backend.control() is not True:
            raise RuntimeError('authority lost')

    def recover_and_start(self):
        with self.guard:
            if self.state != 'locked':
                raise RuntimeError('recovery unavailable')
            self.state = 'uncertain'
            try:
                self.check()
                self.backend.fence()
                self.check()
                generation = self.backend.recover()
                self.check()
                self.backend.validate(generation)
                self.check()
                self.backend.start(generation)
                self.check()
            except BaseException:
                # No release or retry after an ambiguous side effect.
                raise
            self.state = 'running'

    def stop(self):
        with self.guard:
            if self.state != 'running':
                raise RuntimeError('stop unavailable')
            self.state = 'uncertain'
            self.check()
            self.backend.fence()
            self.check()
            self.state = 'locked'

    def close_for_test(self):
        # Only the test harness may discard uncertain simulated writers.
        os.close(self.fd)
        os.close(self.sfd)


class Backend:
    def __init__(self):
        self.events = []
        self.fail = None
        self.authority = True

    def control(self):
        self.events.append('control')
        return self.authority

    def action(self, name):
        self.events.append(name)
        if self.fail == name:
            raise RuntimeError(name)

    def fence(self):
        self.action('fence')

    def recover(self):
        self.action('recover')
        return 'generation'

    def validate(self, generation):
        self.action('validate')

    def start(self, generation):
        self.action('start')


class LifecycleModelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # Root-only production ownership checks are unrelated to this model.
        self.verify = patch.object(update_lock, 'verify')
        self.verify.start()
        self.addCleanup(self.verify.stop)
        self.backend = Backend()
        self.owner = ModelOwner(self.tmp.name, self.backend)
        self.addCleanup(self.owner.close_for_test)

    def test_persistent_shared_lock_and_order(self):
        with self.assertRaises(BlockingIOError):
            update_lock.acquire(self.tmp.name)
        self.owner.recover_and_start()
        self.assertEqual(self.backend.events, ['control', 'fence', 'control', 'recover',
                                               'control', 'validate', 'control', 'start', 'control'])
        self.owner.stop()
        self.assertEqual(self.owner.state, 'locked')
        self.assertTrue(os.path.exists(os.path.join(self.tmp.name, update_lock.LOCK)))

    def test_failure_poisoned_without_start_or_retry(self):
        for step in ('fence', 'recover', 'validate'):
            with self.subTest(step=step):
                self.backend.fail = step
                with self.assertRaises(RuntimeError):
                    self.owner.recover_and_start()
                self.assertNotIn('start', self.backend.events)
                with self.assertRaises(RuntimeError):
                    self.owner.recover_and_start()
                self.owner.state = 'locked'  # Reset only the test model.
                self.backend.events.clear()

    def test_lost_authority_before_start(self):
        original = self.backend.validate
        def lose(generation):
            original(generation)
            self.backend.authority = False
        self.backend.validate = lose
        with self.assertRaisesRegex(RuntimeError, 'authority lost'):
            self.owner.recover_and_start()
        self.assertNotIn('start', self.backend.events)
        self.assertEqual(self.owner.state, 'uncertain')

    def test_start_and_stop_are_serialized(self):
        entered, release = threading.Event(), threading.Event()
        original = self.backend.start
        def start(generation):
            entered.set()
            if not release.wait(5):
                raise RuntimeError('test timeout')
            original(generation)
        self.backend.start = start
        errors = []
        def invoke(fn):
            try:
                fn()
            except BaseException as exc:
                errors.append(exc)
        first = threading.Thread(target=invoke, args=(self.owner.recover_and_start,))
        second = threading.Thread(target=invoke, args=(self.owner.stop,))
        first.start()
        self.assertTrue(entered.wait(5))
        second.start()
        self.assertEqual(self.backend.events.count('fence'), 1)
        release.set()
        first.join(5)
        second.join(5)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(self.backend.events.count('fence'), 2)
        self.assertEqual(self.owner.state, 'locked')


if __name__ == '__main__':
    unittest.main()
