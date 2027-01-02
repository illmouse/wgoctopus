import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class StageClosedCLITest(unittest.TestCase):
    def test_public_stage_fails_without_modifying_candidate(self):
        script = Path(__file__).with_name('update-agent.py')
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / 'candidate'
            candidate.write_bytes(b'candidate')
            result = subprocess.run(
                [sys.executable, str(script), 'stage', str(candidate),
                 '--destination', '/usr/local/bin/wgoctopus-agent',
                 '--state-directory', '/var/lib/wgoctopus', '--sha256', '0' * 64],
                capture_output=True, text=True, timeout=5, check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('staging disabled', result.stderr)
            self.assertEqual(result.stdout, '')
            self.assertEqual(list(Path(tmp).iterdir()), [candidate])
            self.assertEqual(candidate.read_bytes(), b'candidate')


if __name__ == '__main__':
    unittest.main()
