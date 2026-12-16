import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class OrchestratorWorkflowTests(unittest.TestCase):
    def test_docker_test_gate_shell(self):
        for name in ('release.yml', 'orchestrator-image.yml'):
            with self.subTest(workflow=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                docker = root / 'docker'
                docker.write_text('#!/bin/sh\nprintf "%s\\0" "$@" > "$ARGS_FILE"\nexit "${DOCKER_STATUS:-0}"\n')
                docker.chmod(0o755)
                text = (ROOT / '.github/workflows' / name).read_text()
                lines = text.splitlines()
                start = next(i for i, line in enumerate(lines) if 'set -o pipefail' in line)
                command = []
                for line in lines[start:]:
                    if not line.startswith('          '):
                        break
                    command.append(line[10:])
                env = {**os.environ, 'PATH': f'{root}:{os.environ["PATH"]}',
                       'RUNNER_TEMP': directory, 'ARGS_FILE': str(root / 'args')}
                for status in (0, 7):
                    env['DOCKER_STATUS'] = str(status)
                    result = subprocess.run(['bash', '-e', '-c', '\n'.join(command)],
                                            cwd=ROOT, env=env, capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, status, result.stderr)
                    args = (root / 'args').read_bytes().decode().rstrip('\0').split('\0')
                    self.assertEqual(args[0], 'run')
                    self.assertEqual(args.count('python:3.12-slim'), 1)
                    image = args.index('python:3.12-slim')
                    self.assertEqual(args[image + 1:image + 3], ['sh', '-c'])
                    self.assertIn('tests/test_provision*.py', args[image + 3])


if __name__ == '__main__':
    unittest.main()
