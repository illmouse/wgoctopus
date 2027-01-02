import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


class CommandSupervisorTests(unittest.TestCase):
    def test_cli_fails_without_operations(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = subprocess.run([sys.executable, str(HERE / 'command_supervisor.py'), 'preflight'],
                               cwd=tmp, capture_output=True, text=True, timeout=5)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn('authorities are unavailable', p.stderr)
            self.assertEqual(os.listdir(tmp), [])

    def test_missing_authority_fails_before_lock(self):
        code = "from command_supervisor import supervise; supervise('missing', 'missing', None, None, lambda _: None)"
        p = subprocess.run([sys.executable, '-c', code], cwd=HERE, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('shared update session required', p.stderr)

    def test_coordinator_rejects_before_publication(self):
        from transaction_supervisor import _Coordinator, stable, trial
        from unittest.mock import Mock

        a = {'release': 'a' * 64, 'state': 'old'}
        b = {'release': 'b' * 64, 'state': 'new'}
        for record in (trial(a, b), stable(a)):
            with self.subTest(phase=record['phase']):
                store, processes = Mock(), Mock()
                store.read.return_value = record
                events = []
                processes.stop_all.side_effect = lambda: events.append('stop')
                def reject(generation):
                    self.assertEqual(events, ['stop'])
                    self.assertEqual(generation, a)
                    store.write.assert_not_called()
                    processes.start_stable.assert_not_called()
                    raise ValueError('rejected')
                core = _Coordinator(store, processes, None, reject)
                with self.assertRaisesRegex(ValueError, 'rejected'):
                    core.recover()
                store.write.assert_not_called()
                processes.start_stable.assert_not_called()

    def test_validation_failure_preserves_manifest(self):
        code = r'''
import sys
from pathlib import Path
from command_supervisor import supervise, WriterAuthority, ValidationAuthority
from transaction_supervisor import ManifestStore, Supervisor, trial, stable
from local_supervisor import StableLock
a = {'release': 'a'*64, 'state': 'old'}
b = {'release': 'b'*64, 'state': 'new'}
store = ManifestStore(sys.argv[1])
record = trial(a, b) if sys.argv[2] == 'trial' else stable(a)
store.write(record)
path = Path(sys.argv[1]) / 'manifest.json'
before = path.read_bytes()
inode = path.stat().st_ino
events = []
class W(WriterAuthority):
 supports_update = False
 def stop_all(self): events.append('stop')
 def start_stable(self, g): raise AssertionError('unexpected start')
class V(ValidationAuthority):
 def validate_recovery(self, g):
  assert g == a and store.read() == record and events == ['stop']
  try: StableLock(sys.argv[1]).__enter__()
  except BlockingIOError: pass
  else: raise AssertionError('lock not held')
  events.append('validate')
  raise ValueError('injected validation failure')
try: Supervisor(StableLock(sys.argv[1]), store, W(), None, V().validate_recovery).run(lambda _: (_ for _ in ()).throw(AssertionError('callback')))
except ValueError as e: assert str(e) == 'injected validation failure'
else: raise AssertionError('validation failure ignored')
assert events == ['stop', 'validate']
assert path.read_bytes() == before and path.stat().st_ino == inode
assert store.read() == record
'''
        for phase in ('trial', 'stable'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as tmp:
                p = subprocess.run([sys.executable, '-c', code, tmp, phase], cwd=HERE,
                                   capture_output=True, text=True, timeout=5)
                self.assertEqual(p.returncode, 0, p.stderr)

    def test_recovery_under_lock_and_contention(self):
        code = r'''
import sys
from command_supervisor import supervise, WriterAuthority, ValidationAuthority
from transaction_supervisor import ManifestStore, Supervisor, trial, stable, UnsupportedUpdate
from local_supervisor import StableLock
a = {'release': 'a'*64, 'state': 'old'}
b = {'release': 'b'*64, 'state': 'new'}
store = ManifestStore(sys.argv[1])
store.write(trial(a, b))
events = []
class W(WriterAuthority):
 supports_update = False
 def stop_all(self): events.append('stop')
 def start_stable(self, g):
  assert store.read() == stable(a) and g == a
  events.append('start')
class V(ValidationAuthority):
 def validate_recovery(self, g):
  assert store.read() == trial(a, b) and g == a
  try: StableLock(sys.argv[1]).__enter__()
  except BlockingIOError: pass
  else: raise AssertionError('lock not held during validation')
  assert events == ['stop']
  events.append('validate')
def session(update):
 assert events == ['stop', 'validate', 'start']
 try: StableLock(sys.argv[1]).__enter__()
 except BlockingIOError: pass
 else: raise AssertionError('lock not held')
 try: update(b)
 except UnsupportedUpdate: pass
 else: raise AssertionError('update permitted')
Supervisor(StableLock(sys.argv[1]), store, W(), None, V().validate_recovery).run(session)
assert events == ['stop', 'validate', 'start', 'stop']
'''
        with tempfile.TemporaryDirectory() as tmp:
            p = subprocess.run([sys.executable, '-c', code, tmp], cwd=HERE, capture_output=True, text=True, timeout=5)
            self.assertEqual(p.returncode, 0, p.stderr)


if __name__ == '__main__':
    unittest.main()
