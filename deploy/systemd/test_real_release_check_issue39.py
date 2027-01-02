import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

import command_supervisor
import trusted_state_check
import update_lock
from test_offline_state import OfflineStateTest


class RealReleaseCheck(unittest.TestCase):
    def test_selected_release_checks_exact_generation_bytes(self):
        binary = os.environ.get('WGOCTOPUS_TEST_AGENT')
        if not binary:
            self.skipTest('set WGOCTOPUS_TEST_AGENT to the built agent')
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            releases = root / 'releases'
            generations = root / 'generations'
            releases.mkdir(mode=0o700)
            generations.mkdir(mode=0o700)
            generation = generations / 'old'
            generation.mkdir(mode=0o700)
            digest = hashlib.sha256(Path(binary).read_bytes()).hexdigest()
            executable = releases / digest
            shutil.copyfile(binary, executable)
            executable.chmod(0o755)
            check = command_supervisor.release_checker(str(releases))
            validation = command_supervisor.GenerationStateValidation(str(generations), check)
            record = {'release': digest, 'state': 'old'}
            # Fixture ownership differs from installed root-owned directories.
            original = trusted_state_check._digest
            def local_digest(fd):
                with mock.patch.object(trusted_state_check.os, 'fstat', side_effect=metadata):
                    return original(fd)
            real_fstat = os.fstat
            def metadata(fd):
                st = real_fstat(fd)
                class RootMetadata:
                    st_uid = st_gid = 0
                    def __getattr__(self, name):
                        return getattr(st, name)
                return RootMetadata()
            with mock.patch.object(update_lock, 'verify'), mock.patch.object(trusted_state_check, '_digest', side_effect=local_digest):
                validation.validate_recovery(record)
                state = generation / 'state.json'
                state.write_bytes(b'{"revision":1,"interfaces":[]}')
                state.chmod(0o600)
                with OfflineStateTest().root_metadata():
                    validation.validate_recovery(record)
                    state.write_bytes(b'not json')
                    with self.assertRaisesRegex(ValueError, 'rejected state'):
                        validation.validate_recovery(record)


if __name__ == '__main__':
    unittest.main()
