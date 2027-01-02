import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import durable_state as ds


class DurableStateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / 'state'
        self.gens = self.root / 'gens'
        self.state.mkdir(mode=0o700)
        self.gens.mkdir(mode=0o700)
        p = mock.patch.object(ds.update_lock, 'verify', side_effect=lambda fd, directory=False, new=False: None)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(ds.stopped_guard, 'require_stopped')
        self.stopped = p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(ds, '_require_trusted_state_check')
        self.check_state_patcher = p; p.start()
        self.addCleanup(p.stop)
        def observation(fd):
            entries = set(os.listdir(fd)) - {ds.update_lock.LOCK}
            if entries - {'state.json'}:
                raise ValueError('unknown')
            try:
                data = (self.state / 'state.json').read_bytes()
            except FileNotFoundError:
                return {'present': False, 'sha256': None}
            return {'present': True, 'sha256': hashlib.sha256(data).hexdigest()}
        p = mock.patch.object(ds.offline_state, 'snapshot', side_effect=observation)
        p.start()
        self.addCleanup(p.stop)

    def snap(self, name='a'):
        ds.snapshot(self.state, self.gens, name)

    def restore(self, source='a', dest='b'):
        ds.restore_copy(self.state, self.gens, source, dest)

    def test_missing_checker_blocks_snapshot(self):
        self.check_state_patcher.stop()
        with self.assertRaisesRegex(RuntimeError, 'trusted old-release'):
            self.snap()
        self.assertEqual(list(self.gens.iterdir()), [])

    def test_orphan_blocks_without_deletion(self):
        orphan = self.gens / 'tmp_unknown'
        orphan.mkdir()
        (orphan / 'state.json').write_bytes(b'secret')
        with self.assertRaisesRegex(ValueError, 'manual investigation'):
            self.snap()
        self.assertEqual((orphan / 'state.json').read_bytes(), b'secret')

    def test_roundtrip_independent_and_absent(self):
        state = self.state / 'state.json'
        state.write_bytes(b'{"key":"secret"}')
        state.chmod(0o600)
        self.snap()
        self.restore()
        a, b = self.gens / 'a/state.json', self.gens / 'b/state.json'
        self.assertEqual(a.read_bytes(), state.read_bytes())
        self.assertEqual(b.read_bytes(), state.read_bytes())
        self.assertEqual(len({state.stat().st_ino, a.stat().st_ino, b.stat().st_ino}), 3)
        state.unlink()
        self.snap('empty')
        self.restore('empty', 'empty_copy')
        self.assertFalse((self.gens / 'empty_copy/state.json').exists())

    def test_unknown_corrupt_and_stopped_guard(self):
        (self.state / '.frozen-uncertain').touch()
        with self.assertRaises(ValueError): self.snap()
        (self.state / '.frozen-uncertain').unlink()
        self.stopped.side_effect = ValueError('running')
        with self.assertRaises(ValueError): self.snap()
        self.stopped.side_effect = None
        (self.state / 'state.json').write_bytes(b'broken')
        with self.assertRaises(ValueError): self.snap()
        (self.state / 'state.json').write_bytes(b'{}')
        self.snap()
        (self.gens / 'a/state.json').write_bytes(b'{"corrupt":true}')
        with self.assertRaises(ValueError): self.restore()
        self.assertFalse((self.gens / 'b').exists())

    def test_failure_fsync_keeps_original_and_retry(self):
        (self.state / 'state.json').write_bytes(b'{}')
        with mock.patch.object(ds.os, 'fsync', side_effect=OSError('injected')):
            with self.assertRaises(OSError): self.snap()
        self.assertFalse((self.gens / 'a').exists())
        self.assertEqual((self.state / 'state.json').read_bytes(), b'{}')
        self.snap()
        self.restore()

    def test_no_overwrite_and_invalid_name(self):
        self.snap()
        with self.assertRaises(FileExistsError): self.snap()
        with self.assertRaises(ValueError): self.snap('../bad')
        self.restore()

    def test_symlink_with_trailing_slash_rejected(self):
        link = self.root / 'link'
        link.symlink_to(self.gens, target_is_directory=True)
        with self.assertRaises(OSError):
            ds.snapshot(self.state, str(link) + '/', 'a')
        link.unlink()
        link.symlink_to(self.state, target_is_directory=True)
        with self.assertRaises(OSError):
            ds.snapshot(str(link) + '/', self.gens, 'a')

    def test_fsync_failure_before_rename_cleans_temp(self):
        (self.state / 'state.json').write_bytes(b'{}')
        with mock.patch.object(ds.os, 'fsync', side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                self.snap()
        self.assertEqual(list(self.gens.iterdir()), [])

    def test_fsync_failure_after_rename_is_uncertain(self):
        original = ds.os.fsync
        calls = 0
        def fail_last(fd):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError('injected')
            original(fd)
        with mock.patch.object(ds.os, 'fsync', side_effect=fail_last):
            with self.assertRaises(ds.PublicationUncertainError):
                self.snap()
        self.assertTrue((self.gens / 'a').is_dir())
        self.restore()

    def test_partial_generation_is_not_restored(self):
        p = self.gens / 'a'
        p.mkdir(mode=0o700)
        (p / 'state.json').write_bytes(b'{}')
        with self.assertRaises(ValueError): self.restore()


class CrashPublicationTest(unittest.TestCase):
    def test_crash_at_each_fsync_boundary(self):
        import subprocess
        import sys
        code = '''
import os, sys
import durable_state as ds
ds.update_lock.verify = lambda *a, **k: None
parent = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
original = os.fsync
count = 0
def crash(fd):
    global count
    count += 1
    if count == int(sys.argv[2]):
        os._exit(88)
    original(fd)
ds.os.fsync = crash
ds._publish(parent, 'snapshot', b'{}')
'''
        for boundary in range(1, 5):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory() as root:
                result = subprocess.run([sys.executable, '-c', code, root, str(boundary)], check=False)
                self.assertEqual(result.returncode, 88)
                parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with mock.patch.object(ds.update_lock, 'verify'):
                        if boundary < 4:
                            self.assertFalse((Path(root) / 'snapshot').exists())
                            with self.assertRaises(FileNotFoundError):
                                ds._load(parent, 'snapshot')
                            temps = list(Path(root).glob('tmp_*'))
                            self.assertEqual(len(temps), 1)
                            if boundary == 1:
                                temps[0].rename(Path(root) / 'incomplete')
                                with self.assertRaisesRegex(ValueError, 'incomplete or unexpected generation'):
                                    ds._load(parent, 'incomplete')
                        else:
                            self.assertTrue((Path(root) / 'snapshot').is_dir())
                            self.assertEqual(list(Path(root).glob('tmp_*')), [])
                            with mock.patch.object(ds, '_require_trusted_state_check'):
                                self.assertEqual(ds._load(parent, 'snapshot'), b'{}')
                finally:
                    os.close(parent)


if __name__ == '__main__':
    unittest.main()
