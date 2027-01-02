import fcntl
import os
import tempfile
import unittest
from unittest import mock

import update_lock
import update_session


class UpdateSessionTest(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest('lock contract requires root-owned state')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.chmod(self.tmp.name, 0o700)

    def test_stop_precedes_runtime_lock_and_guard(self):
        events = []
        acquire = update_lock.acquire
        def stop(*args, **kwargs):
            events.append('stop')
        def lock(path):
            events.append('lock')
            return acquire(path)
        def guard(**kwargs):
            events.append('guard')
        with mock.patch.object(update_session.subprocess, 'run', side_effect=stop), \
             mock.patch.object(update_session.update_lock, 'acquire', side_effect=lock), \
             mock.patch.object(update_session.stopped_guard, 'require_stopped', side_effect=guard):
            with update_session.stopped_session(self.tmp.name):
                events.append('body')
        self.assertEqual(events, ['stop', 'lock', 'guard', 'body'])

    def test_concurrent_updater_cannot_stop_service(self):
        path = os.path.join(self.tmp.name, '.wgoctopus-agent.updater.lock')
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mock.patch.object(update_session.subprocess, 'run') as stop:
            with self.assertRaises(BlockingIOError):
                with update_session.stopped_session(self.tmp.name):
                    self.fail('unexpected entry')
            stop.assert_not_called()

    def test_guard_failure_releases_both_locks(self):
        with mock.patch.object(update_session.subprocess, 'run'), \
             mock.patch.object(update_session.stopped_guard, 'require_stopped', side_effect=ValueError('busy')):
            with self.assertRaises(ValueError):
                with update_session.stopped_session(self.tmp.name):
                    self.fail('unexpected entry')
        with mock.patch.object(update_session.subprocess, 'run'), \
             mock.patch.object(update_session.stopped_guard, 'require_stopped'):
            with update_session.stopped_session(self.tmp.name):
                pass


if __name__ == '__main__':
    unittest.main()
