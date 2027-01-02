import os
import subprocess
import sys
import tempfile
import unittest

import local_supervisor as local
import transaction_supervisor as tx


class LocalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def contender(self):
        code = 'import sys; from local_supervisor import StableLock; l=StableLock(sys.argv[1]); l.__enter__()'
        return subprocess.run([sys.executable, '-c', code, self.tmp.name], capture_output=True)

    def test_lock_exclusive_independent_of_generations(self):
        os.mkdir(os.path.join(self.tmp.name, 'generation_a'))
        os.mkdir(os.path.join(self.tmp.name, 'generation_b'))
        lock = local.StableLock(self.tmp.name)
        with lock:
            self.assertNotEqual(self.contender().returncode, 0)
            os.rename(os.path.join(self.tmp.name, 'generation_a'), os.path.join(self.tmp.name, 'generation_c'))
            self.assertNotEqual(self.contender().returncode, 0)
            self.assertFalse(os.get_inheritable(lock.fd))
        self.assertEqual(self.contender().returncode, 0)

    def test_owner_death_releases_lock(self):
        code = 'import sys,time; from local_supervisor import StableLock; l=StableLock(sys.argv[1]); l.__enter__(); print("ready",flush=True); time.sleep(60)'
        p = subprocess.Popen([sys.executable, '-c', code, self.tmp.name], stdout=subprocess.PIPE)
        try:
            self.assertEqual(p.stdout.readline(), b'ready\n')
            self.assertNotEqual(self.contender().returncode, 0)
        finally:
            p.kill()
            p.wait(timeout=3)
            p.stdout.close()
        self.assertEqual(self.contender().returncode, 0)

    def test_fork_retains_lock_until_child_exits(self):
        lock = local.StableLock(self.tmp.name)
        lock.__enter__()
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(write_fd)
            try:
                try:
                    lock.__exit__(None, None, None)
                except RuntimeError:
                    pass
                else:
                    os._exit(2)
                os.read(read_fd, 1)
            finally:
                os._exit(0)
        os.close(read_fd)
        try:
            lock.__exit__(None, None, None)
            self.assertNotEqual(self.contender().returncode, 0)
        finally:
            os.close(write_fd)
            _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        self.assertEqual(self.contender().returncode, 0)

    def test_unsafe_permissions_rejected(self):
        os.chmod(self.tmp.name, 0o755)
        with self.assertRaisesRegex(ValueError, 'directory'):
            local.StableLock(self.tmp.name).__enter__()
        os.chmod(self.tmp.name, 0o700)
        path = os.path.join(self.tmp.name, 'supervisor.lock')
        with open(path, 'w'):
            pass
        os.chmod(path, 0o644)
        with self.assertRaisesRegex(ValueError, 'file'):
            local.StableLock(self.tmp.name).__enter__()

    def test_fence_failure_blocks_start(self):
        class Fence:
            def stop_and_verify(self, timeout):
                raise OSError('fence failed')
        processes = local.LocalProcesses(lambda _: [sys.executable, '-c', 'pass'], Fence())
        with self.assertRaisesRegex(OSError, 'fence failed'):
            processes.stop_all()
        with self.assertRaisesRegex(RuntimeError, 'fencing'):
            processes.start_stable({})

    def test_recovery_and_unsupported_update(self):
        class Fence:
            def stop_and_verify(self, timeout):
                pass
        a = {'release': 'a' * 64, 'state': 'old'}
        b = {'release': 'b' * 64, 'state': 'new'}
        store = tx.ManifestStore(self.tmp.name)
        store.write(tx.trial(a, b))
        lockdir = os.path.join(self.tmp.name, 'lock')
        os.mkdir(lockdir, 0o700)
        processes = local.LocalProcesses(lambda _: [sys.executable, '-c', 'import time; time.sleep(60)'], Fence())
        prepared = []
        entry = tx.Supervisor(local.StableLock(lockdir), store, processes, lambda *args: prepared.append(args), lambda generation: None)
        def session(update):
            child = processes.child
            self.assertEqual(store.read(), tx.stable(a))
            with self.assertRaises(tx.UnsupportedUpdate):
                update(b)
            self.assertIs(processes.child, child)
            self.assertIsNone(child.poll())
            self.assertEqual(store.read(), tx.stable(a))
            self.assertEqual(prepared, [])
        entry.run(session)
        self.assertIsNone(processes.child)

    def test_lifecycle_waits_and_invokes_fence(self):
        class Fence:
            def stop_and_verify(self, timeout):
                if processes.child is not None:
                    self_test.assertIsNotNone(processes.child.poll())
        self_test = self
        processes = local.LocalProcesses(lambda _: [sys.executable, '-c', 'import time; time.sleep(60)'], Fence())
        processes.stop_all()
        child = processes.start_stable({})
        processes.stop_all()
        self.assertIsNotNone(child.poll())

    def test_unknown_fencing_blocks_supervisor_and_start(self):
        p = local.LocalProcesses(lambda _: [sys.executable, '-c', 'pass'])
        store = tx.ManifestStore(self.tmp.name)
        generation = {'release': 'a' * 64, 'state': 'a'}
        store.write(tx.stable(generation))
        lockdir = os.path.join(self.tmp.name, 'lock')
        os.mkdir(lockdir, 0o700)
        supervisor = tx.Supervisor(local.StableLock(lockdir), store, p, lambda a, b: None, lambda generation: None)
        called = []
        with self.assertRaisesRegex(RuntimeError, 'fencing'):
            supervisor.run(lambda update: called.append(True))
        self.assertEqual(called, [])
        with self.assertRaisesRegex(RuntimeError, 'fencing'):
            p.start_stable(generation)


if __name__ == '__main__':
    unittest.main()
