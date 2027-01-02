# Fail closed before any subprocess or signal operation. The PID-file race and
# anchor-death cleanup cannot be made safe by checking a numeric PID alone.
import unittest
raise unittest.SkipTest('unsafe subprocess ownership and cleanup')

"""Isolated process integration; test authorities are not production fencing."""
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from transaction_supervisor import ManifestStore, stable, trial

OLD = {'release': 'a' * 64, 'state': 'old'}
NEW = {'release': 'b' * 64, 'state': 'new'}


def alive(pid):
    try:
        # Orphaned processes can remain zombies until their new parent reaps them.
        return Path(f'/proc/{pid}/stat').read_text().split(') ')[1][0] != 'Z'
    except (FileNotFoundError, ProcessLookupError):
        return False


def wait_until(predicate):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError('timed out waiting for subprocess')


def child(root, mode):
    from command_supervisor import supervise, WriterAuthority, ValidationAuthority

    root = Path(root)
    store = ManifestStore(root)
    pidfile = root / 'writer.pid'
    original = store.read()

    def checkpoint(name):
        print(name, flush=True)
        if sys.stdin.readline().strip() != 'continue':
            raise RuntimeError('test controller disconnected')

    class TestWriters(WriterAuthority):
        def stop_all(self):
            if pidfile.exists():
                pid = int(pidfile.read_text())
                if alive(pid):
                    assert os.getpgid(pid) == os.getpgrp()
                    os.kill(pid, signal.SIGTERM)
                    wait_until(lambda: not alive(pid))
                pidfile.unlink()
            checkpoint('stopped')

        def start_stable(self, generation):
            assert generation == OLD and store.read() == stable(OLD)
            assert (root / 'manifest.json').stat().st_ino != inode
            checkpoint('published')
            proc = subprocess.Popen([sys.executable, '-c',
                                     'import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text(str(__import__("os").getpid())); time.sleep(300)',
                                     str(root / 'writer-state')],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, close_fds=True)
            pidfile.write_text(str(proc.pid))
            assert proc.poll() is None
            checkpoint('started')

    class TestValidation(ValidationAuthority):
        def validate_recovery(self, generation):
            assert generation == OLD and store.read() == original
            checkpoint('validated')
            if mode == 'reject':
                raise ValueError('test rejection')

    inode = (root / 'manifest.json').stat().st_ino
    try:
        supervise(root, root, TestWriters(), TestValidation(), lambda _: checkpoint('session'))
    except ValueError as exc:
        if mode != 'reject' or str(exc) != 'test rejection':
            raise


class SupervisorSubprocessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)
        self.children = []
        self.addCleanup(self.tmp.cleanup)
        # A live leader prevents reuse of the process group ID.
        self.anchor = subprocess.Popen([sys.executable, '-c', 'import signal; signal.pause()'],
                                       process_group=0, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.cleanup_processes)

    def cleanup_processes(self):
        try:
            if self.anchor.poll() is None:
                os.killpg(self.anchor.pid, signal.SIGKILL)
            else:
                raise AssertionError('test process group anchor exited unexpectedly')
        finally:
            try:
                for p in self.children:
                    try:
                        p.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.communicate(timeout=5)
            finally:
                self.anchor.wait(timeout=5)

    def launch(self, mode='normal'):
        p = subprocess.Popen([sys.executable, str(__file__), 'child', str(self.root), mode],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, bufsize=1, process_group=self.anchor.pid)
        self.children.append(p)
        return p

    def event(self, p, expected):
        ready, _, _ = select.select([p.stdout], [], [], 5)
        self.assertTrue(ready, 'supervisor event timeout')
        self.assertEqual(p.stdout.readline().strip(), expected)

    def proceed(self, p):
        p.stdin.write('continue\n')
        p.stdin.flush()

    def finish(self, p):
        self.proceed(p)
        self.event(p, 'stopped')
        self.proceed(p)
        _, err = p.communicate(timeout=5)
        self.assertEqual(p.returncode, 0, err)
        self.assertFalse((self.root / 'writer.pid').exists())

    def test_trial_recovery_and_concurrent_lock(self):
        ManifestStore(self.root).write(trial(OLD, NEW))
        p = self.launch()
        for event in ('stopped', 'validated', 'published', 'started', 'session'):
            self.event(p, event)
            if event != 'session':
                self.proceed(p)
        writer = int((self.root / 'writer.pid').read_text())
        self.assertTrue(alive(writer))
        wait_until(lambda: (self.root / 'writer-state').exists() and
                   (self.root / 'writer-state').read_text() == str(writer))
        contender = self.launch()
        _, err = contender.communicate(timeout=5)
        self.assertNotEqual(contender.returncode, 0)
        self.assertIn('BlockingIOError', err)
        self.finish(p)
        self.assertFalse(alive(writer))
        self.assertEqual(ManifestStore(self.root).read(), stable(OLD))

    def test_validation_rejection_preserves_manifest(self):
        for record in (trial(OLD, NEW), stable(OLD)):
            with self.subTest(phase=record['phase']):
                ManifestStore(self.root).write(record)
                path = self.root / 'manifest.json'
                before = (path.read_bytes(), path.stat().st_ino)
                p = self.launch('reject')
                for event in ('stopped', 'validated', 'stopped'):
                    self.event(p, event)
                    self.proceed(p)
                _, err = p.communicate(timeout=5)
                self.assertEqual(p.returncode, 0, err)
                self.assertEqual((path.read_bytes(), path.stat().st_ino), before)

    def test_killed_supervisor_can_recover_again(self):
        for point in ('validated', 'published', 'session'):
            with self.subTest(point=point):
                (self.root / 'writer-state').unlink(missing_ok=True)
                ManifestStore(self.root).write(trial(OLD, NEW))
                p = self.launch()
                for event in ('stopped', 'validated', 'published', 'started', 'session'):
                    self.event(p, event)
                    if event == point:
                        break
                    self.proceed(p)
                old_pid = int((self.root / 'writer.pid').read_text()) if point == 'session' else None
                if old_pid is not None:
                    wait_until(lambda: (self.root / 'writer-state').exists() and
                               (self.root / 'writer-state').read_text() == str(old_pid))
                    self.assertTrue(alive(old_pid))
                p.kill()
                p.communicate(timeout=5)
                self.assertEqual(p.returncode, -signal.SIGKILL)
                self.assertEqual(ManifestStore(self.root).read(),
                                 trial(OLD, NEW) if point == 'validated' else stable(OLD))
                recovery = self.launch()
                for event in ('stopped', 'validated', 'published', 'started', 'session'):
                    self.event(recovery, event)
                    if event == 'stopped' and old_pid is not None:
                        self.assertFalse(alive(old_pid))
                    if event != 'session':
                        self.proceed(recovery)
                self.finish(recovery)
                self.assertEqual(ManifestStore(self.root).read(), stable(OLD))


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'child':
        child(sys.argv[2], sys.argv[3])
    else:
        unittest.main()
