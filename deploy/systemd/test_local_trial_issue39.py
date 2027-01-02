"""Controlled direct child only; not a production fencing test."""
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import update_lock
from local_supervisor import LocalProcesses, StableLock
from transaction_supervisor import ManifestStore, Supervisor, stable

OLD = {'release': 'a' * 64, 'state': 'old'}
NEW = {'release': 'b' * 64, 'state': 'new'}

# This controlled child has no descendants or external writers.
AGENT = r'''
import os, socket, time
from pathlib import Path
state = Path(os.environ['WGOCTOPUS_STATE_DIR'])
os.fstat(int(os.environ['WGOCTOPUS_UPDATE_LOCK_FD']))
if 'WGOCTOPUS_TRIAL_FD' not in os.environ:
    while True: time.sleep(1)
s = socket.socket(fileno=int(os.environ['WGOCTOPUS_TRIAL_FD']))
def send(x): s.sendall((x + '\n').encode())
def recv():
    b = b''
    while not b.endswith(b'\n'):
        c = s.recv(1)
        if not c: raise SystemExit()
        b += c
    return b
send('READY %d %s' % (os.getpid(), os.environ['WGOCTOPUS_TRIAL_NONCE']))
assert recv() == b'QUIESCE\n'
send('QUIESCED')
assert recv() == b'COMMIT\n'
(state / 'opened').write_text('yes')
send('OPENED')
while s.recv(1): pass
'''

class TestProcesses(LocalProcesses):
    supports_update = True  # Valid only for this direct-child test fixture.

class Fence:
    def stop_and_verify(self, timeout):
        pass  # The fixture creates no children beyond the tracked process.

class LocalTrialTests(unittest.TestCase):
    def exercise(self, fail):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(update_lock, 'verify'):
            root = Path(root)
            (root / 'generations' / 'old').mkdir(parents=True)
            (root / 'generations' / 'old' / 'data').write_text('previous')
            store = ManifestStore(root)
            store.write(stable(OLD))
            lock = StableLock(root, update_lock_session=True)
            def prepare(previous, candidate):
                shutil.copytree(root / 'generations' / previous['state'], root / 'generations' / candidate['state'])
            def sync(candidate):
                path = root / 'generations' / candidate['state'] / 'data'
                if fail: raise ValueError('injected sync failure')
                with path.open('rb') as f: os.fsync(f.fileno())
                fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try: os.fsync(fd)
                finally: os.close(fd)
            processes = TestProcesses(lambda _: [sys.executable, '-c', AGENT], Fence(), lock=lock, sync_candidate=sync)
            supervisor = Supervisor(lock, store, processes, prepare, lambda g: (root / 'generations' / g['state'] / 'data').read_text())
            result = supervisor.run(lambda update: update(NEW))
            self.assertEqual(result, not fail)
            self.assertEqual(store.read(), stable(OLD if fail else NEW))
            self.assertEqual((root / 'generations' / 'old' / 'data').read_text(), 'previous')
            self.assertEqual((root / 'generations' / 'new' / 'data').read_text(), 'previous')
            self.assertEqual((root / 'generations' / 'new' / 'opened').exists(), not fail)

    def test_commit(self): self.exercise(False)
    def test_rollback(self): self.exercise(True)

if __name__ == '__main__': unittest.main()
