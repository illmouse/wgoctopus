import fcntl
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class StableSupervisorTest(unittest.TestCase):
    def test_experimental_supervisor_refuses_before_launch(self):
        with tempfile.TemporaryDirectory() as root:
            agent = Path(root) / 'fake.py'
            marker = Path(root) / 'started'
            agent.write_text("from pathlib import Path\nPath(%r).touch()\n" % str(marker))
            code = ("import runpy,sys; m=runpy.run_path(sys.argv[1]); "
                    "m['run'](sys.argv[2],sys.argv[3])")
            proc = subprocess.run([sys.executable, '-c', code, str(HERE / 'stable-supervisor.py'),
                                   root, str(agent)], capture_output=True, text=True, timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn('descendant fencing is not implemented', proc.stderr)
            self.assertFalse(marker.exists())
            self.assertFalse((Path(root) / '.wgoctopus-agent.update.lock').exists())


if __name__ == '__main__':
    unittest.main()
