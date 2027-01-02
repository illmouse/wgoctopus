import os
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import stopped_guard as guard


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.slice = self.root / 'system.slice'
        self.slice.mkdir()
        self.unit = self.slice / guard.UNIT
        self.unit.mkdir()
        self.events = self.unit / 'cgroup.events'
        self.events.write_text('populated 0\nfrozen 0\n')
        self.fake = self.root / 'systemctl'
        self.output = self.root / 'output'
        self.properties = dict(guard.PROPERTIES)
        self.commands = self.root / 'commands'
        self.commands.mkdir()
        self.bus = self.root / 'busctl'
        self.bus.write_text('#!/bin/sh\nfor last do :; done\ncat ' + str(self.commands) + '/"$last"\n')
        self.bus.chmod(0o755)
        for key in ('ExecStartEx', 'ExecStartPreEx', 'ExecStartPostEx', 'ExecStopEx', 'ExecStopPostEx'):
            data = [['/usr/bin/python3', ['/usr/bin/python3',
                '/usr/local/libexec/wgoctopus/launch-agent.py'], [], 0, 0, 0, 0, 0, 0, 0]] if key == 'ExecStartEx' else []
            (self.commands / key).write_text(json.dumps({'type': 'a(sasasttttuii)', 'data': data}))
        self.output.write_text(''.join(f'{k}={v}\n' for k, v in self.properties.items()))
        self.fake.write_text('#!/bin/sh\ncat ' + str(self.output) + '\n')
        self.fake.chmod(0o755)

    def check(self, timeout=1):
        guard.require_stopped(str(self.fake), str(self.root), timeout, False, str(self.bus))

    def test_empty_and_absent(self):
        self.check()
        self.events.unlink()
        self.unit.rmdir()
        self.check()

    def test_each_property_fails_closed(self):
        for key in guard.PROPERTIES:
            for value in (None, 'unexpected'):
                with self.subTest(key=key, value=value):
                    p = dict(self.properties)
                    if value is None:
                        del p[key]
                    else:
                        p[key] = value
                    self.output.write_text(''.join(f'{k}={v}\n' for k, v in p.items()))
                    with self.assertRaises(ValueError):
                        self.check()

    def test_duplicate_and_unknown(self):
        for line in ('MainPID=0\n', 'Unknown=x\n', 'bad\n'):
            with self.subTest(line=line):
                self.output.write_text(''.join(f'{k}={v}\n' for k, v in self.properties.items()) + line)
                with self.assertRaises(ValueError):
                    self.check()

    def test_command_properties_fail_closed(self):
        for key in ('ExecStartPreEx', 'ExecStartPostEx', 'ExecStopEx', 'ExecStopPostEx'):
            path = self.commands / key
            original = path.read_text()
            for value in ({'type': 'a(sasasttttuii)', 'data': [['override']]},
                          {'type': 'unknown', 'data': []}, {'data': []}):
                with self.subTest(key=key, value=value):
                    path.write_text(json.dumps(value))
                    with self.assertRaises(ValueError):
                        self.check()
            path.write_text(original)
        path = self.commands / 'ExecStartEx'
        original = json.loads(path.read_text())
        for index, value in ((0, '/bin/evil'), (1, ['/usr/bin/python3', 'extra']), (2, ['ignore-failure'])):
            changed = json.loads(json.dumps(original))
            changed['data'][0][index] = value
            path.write_text(json.dumps(changed))
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.check()
        path.unlink()
        with self.assertRaises(subprocess.CalledProcessError):
            self.check()

    def test_slice_missing_and_symlink_fail_closed(self):
        self.events.unlink()
        self.unit.rmdir()
        self.slice.rmdir()
        with self.assertRaises(OSError):
            self.check()
        self.slice.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            self.check()

    def test_populated_and_bad_events(self):
        for data in ('populated 1\n', '', 'populated 0\npopulated 0\n', 'populated x\n'):
            self.events.write_text(data)
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.check()
        self.events.unlink()
        with self.assertRaises(OSError):
            self.check()

    def test_systemctl_failure_and_timeout(self):
        self.fake.write_text('#!/bin/sh\nexit 1\n')
        with self.assertRaises(subprocess.CalledProcessError):
            self.check()
        self.fake.write_text('#!/bin/sh\nexec sleep 2\n')
        with self.assertRaises(subprocess.TimeoutExpired):
            self.check(0.05)

    def test_mount_is_verified(self):
        with self.assertRaises(ValueError):
            guard.require_stopped(str(self.fake), str(self.root), busctl=str(self.bus))


if __name__ == '__main__':
    unittest.main()
