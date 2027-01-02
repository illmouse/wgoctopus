"""Controlled direct-child integration, not systemd fencing or power-loss testing."""
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from local_supervisor import StableLock
from transaction_supervisor import ManifestStore, Supervisor, stable, trial

OLD = {'release': 'a' * 64, 'state': 'old'}
NEW = {'release': 'b' * 64, 'state': 'new'}
TIMEOUT = 5
MAX_EVENT_BYTES = 1024


def child(root, mode):
    store = ManifestStore(root)
    original = store.read()

    def checkpoint(event):
        print(event, flush=True)
        if sys.stdin.readline().strip() != 'continue':
            raise RuntimeError('controller disconnected')

    class FakeWriters:
        supports_update = False

        def stop_all(self):
            checkpoint('stopped')

        def start_stable(self, generation):
            assert generation == OLD and store.read() == stable(OLD)
            checkpoint('started')

    def validate(generation):
        assert generation == OLD and store.read() == original
        checkpoint('validated')
        if mode == 'reject':
            raise ValueError('injected rejection')

    supervisor = Supervisor(StableLock(root), store, FakeWriters(), None, validate)
    try:
        supervisor.run(lambda _: checkpoint('session'))
    except ValueError as exc:
        if mode != 'reject' or str(exc) != 'injected rejection':
            raise
        # Exceptional exit retains the lock until this process terminates.
        checkpoint('rejected')


class ControlledSupervisorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.cleanup_tmp)
        self.root = Path(self.tmp.name)
        self.children = []
        self.addCleanup(self.cleanup_children)

    def cleanup_tmp(self):
        if any(p.poll() is None for p in self.children):
            self.tmp._finalizer.detach()
            raise AssertionError('temporary directory retained: ' + str(self.root))
        self.tmp.cleanup()

    def cleanup_children(self):
        errors = []
        for p in self.children:
            try:
                if p.poll() is None:
                    try:
                        p.terminate()
                        p.wait(timeout=TIMEOUT)
                    except Exception as exc:
                        if not isinstance(exc, subprocess.TimeoutExpired):
                            errors.append(exc)
                        if p.poll() is None:
                            try:
                                p.kill()
                            except Exception as exc:
                                errors.append(exc)
                try:
                    p.wait(timeout=TIMEOUT)
                except Exception as exc:
                    errors.append(exc)
                if p.poll() is None:
                    errors.append(RuntimeError(f'child {p.pid} may still be running'))
            except Exception as exc:
                errors.append(exc)
            finally:
                for stream in (p.stdin, p.stdout, p.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception as exc:
                            errors.append(exc)
        if errors:
            raise AssertionError('child cleanup errors: ' +
                                 '; '.join(repr(exc) for exc in errors))

    def launch(self, mode='normal'):
        p = subprocess.Popen([sys.executable, str(Path(__file__).resolve()),
                              'child', str(self.root), mode],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, bufsize=0, close_fds=True)
        self.children.append(p)
        return p

    def event(self, p, expected, timeout=TIMEOUT):
        deadline = time.monotonic() + timeout
        message = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([p.stdout], [], [], remaining)[0]:
                self.fail('supervisor event timeout: ' + expected)
            chunk = os.read(p.stdout.fileno(), 1)
            if not chunk:
                self.fail('supervisor event EOF: ' + expected)
            if chunk == b'\n':
                break
            message.extend(chunk)
            if len(message) > MAX_EVENT_BYTES:
                self.fail('supervisor event too long: ' + expected)
        self.assertEqual(message.decode().strip(), expected)

    def test_partial_event_times_out(self):
        p = subprocess.Popen([sys.executable, '-c',
                              'import sys, time; sys.stdout.write("partial"); '
                              'sys.stdout.flush(); time.sleep(30)'],
                             stdout=subprocess.PIPE)
        self.children.append(p)
        with self.assertRaisesRegex(AssertionError, 'event timeout'):
            self.event(p, 'partial', timeout=0.2)

    def test_cleanup_failure_still_reaps_other_children(self):
        for _ in range(2):
            self.children.append(subprocess.Popen(
                [sys.executable, '-c', 'import time; time.sleep(30)']))
        first, second = self.children
        with mock.patch.object(first, 'terminate', side_effect=OSError('injected failure')):
            with self.assertRaisesRegex(AssertionError, 'injected failure'):
                self.cleanup_children()
        self.assertIsNotNone(first.returncode)
        self.assertIsNotNone(second.returncode)

    def test_kill_failure_waits_and_reports_live_child(self):
        p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
        self.children.append(p)
        try:
            with mock.patch.object(p, 'terminate', side_effect=OSError('terminate failed')):
                with mock.patch.object(p, 'kill', side_effect=OSError('kill failed')):
                    with mock.patch(__name__ + '.TIMEOUT', 0.1):
                        with mock.patch.object(p, 'wait', wraps=p.wait) as wait:
                            with self.assertRaisesRegex(AssertionError, 'kill failed.*may still be running'):
                                self.cleanup_children()
                            wait.assert_called_with(timeout=0.1)
                        self.assertIsNone(p.poll())
                        with self.assertRaisesRegex(AssertionError, 'temporary directory retained'):
                            self.cleanup_tmp()
                        self.assertTrue(self.root.exists())
        finally:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=TIMEOUT)
            if self.root.exists():
                import shutil
                shutil.rmtree(self.root)

    def test_event_eof_before_newline(self):
        p = subprocess.Popen([sys.executable, '-c', 'print("partial", end="")'], stdout=subprocess.PIPE)
        self.children.append(p)
        with self.assertRaisesRegex(AssertionError, 'event EOF'):
            self.event(p, 'partial')

    def test_event_rejects_oversized_message(self):
        p = subprocess.Popen([sys.executable, '-c', f'print("x" * {MAX_EVENT_BYTES + 1})'], stdout=subprocess.PIPE)
        self.children.append(p)
        with self.assertRaisesRegex(AssertionError, 'event too long'):
            self.event(p, 'oversized')

    def test_multiple_events_from_pipe(self):
        p = subprocess.Popen([sys.executable, '-c', 'print("first", "second", sep=chr(10))'], stdout=subprocess.PIPE)
        self.children.append(p)
        self.event(p, 'first')
        self.event(p, 'second')

    def proceed(self, p):
        p.stdin.write(b'continue\n')
        p.stdin.flush()

    def finish(self, p):
        p.stdin.close()
        p.stdin = None
        _, err = p.communicate(timeout=TIMEOUT)
        self.assertEqual(p.returncode, 0, err.decode())

    def locked(self):
        with self.assertRaises(BlockingIOError):
            with StableLock(self.root):
                pass

    def test_trial_recovery_and_concurrent_lock(self):
        store = ManifestStore(self.root)
        store.write(trial(OLD, NEW))
        p = self.launch()
        for event in ('stopped', 'validated', 'started', 'session'):
            self.event(p, event)
            self.locked()
            if event != 'session':
                self.proceed(p)
        self.assertEqual(store.read(), stable(OLD))
        self.proceed(p)
        self.event(p, 'stopped')
        self.locked()
        self.proceed(p)
        self.finish(p)
        with StableLock(self.root):
            pass

    def test_rejection_retains_lock_until_child_exit(self):
        store = ManifestStore(self.root)
        for record in (trial(OLD, NEW), stable(OLD)):
            with self.subTest(phase=record['phase']):
                store.write(record)
                path = self.root / 'manifest.json'
                before = (path.read_bytes(), path.stat().st_ino)
                p = self.launch('reject')
                for event in ('stopped', 'validated', 'rejected'):
                    self.event(p, event)
                    self.locked()
                    if event != 'rejected':
                        self.proceed(p)
                self.assertEqual((path.read_bytes(), path.stat().st_ino), before)
                self.proceed(p)
                self.finish(p)
                with StableLock(self.root):
                    pass

    def test_controlled_child_exit_then_recovery(self):
        store = ManifestStore(self.root)
        for point in ('validated', 'started', 'session'):
            with self.subTest(point=point):
                store.write(trial(OLD, NEW))
                p = self.launch()
                for event in ('stopped', 'validated', 'started', 'session'):
                    self.event(p, event)
                    if event == point:
                        break
                    self.proceed(p)
                p.terminate()
                p.wait(timeout=TIMEOUT)
                self.assertEqual(store.read(), trial(OLD, NEW) if point == 'validated' else stable(OLD))
                recovery = self.launch()
                for event in ('stopped', 'validated', 'started', 'session', 'stopped'):
                    self.event(recovery, event)
                    self.proceed(recovery)
                self.finish(recovery)
                self.assertEqual(store.read(), stable(OLD))


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'child':
        child(sys.argv[2], sys.argv[3])
    else:
        unittest.main()
