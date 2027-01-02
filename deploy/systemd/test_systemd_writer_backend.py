import subprocess
import unittest

from systemd_writer_backend import SystemdWriterBackend


class Reader:
    def __init__(self):
        self.units = {}
        for name in ('supervisor.service', 'writer.service'):
            self.units[name] = dict(Id=name, LoadState='loaded', ActiveState='active',
                                    ControlGroup='/system.slice/' + name, Restart='no',
                                    Delegate='no', Transient='yes', Job='')
        self.jobs = ''
        self.identity = (1, 2)

    def run(self, args, timeout):
        if args[0] == 'list-jobs':
            return self.jobs
        return ''.join(k + '=' + v + '\n' for k, v in self.units[args[1]].items())

    def populated(self, path):
        return self.identity, True


class BackendTest(unittest.TestCase):
    def setUp(self):
        self.reader = Reader()
        self.backend = SystemdWriterBackend('supervisor.service', 'writer.service', self.reader)

    def test_observation_never_grants_authority(self):
        self.assertEqual(self.backend.inspect(1), dict(active_state='active', job=None, populated=True))
        self.assertIs(self.backend.assert_control(1), False)
        with self.assertRaises(RuntimeError):
            self.backend.start('generation', 1)
        with self.assertRaises(RuntimeError):
            self.backend.stop(1)

    def test_missing_and_invalid_properties(self):
        for key in ('Id', 'LoadState', 'ActiveState', 'ControlGroup', 'Restart', 'Delegate', 'Transient', 'Job'):
            with self.subTest(key=key):
                value = self.reader.units['writer.service'].pop(key)
                with self.assertRaises(RuntimeError):
                    self.backend.inspect(1)
                self.reader.units['writer.service'][key] = value
        for key, value in (('Id', 'other.service'), ('Restart', 'always'),
                           ('Delegate', 'yes'), ('Transient', 'no'),
                           ('Job', '7'), ('ControlGroup', '/system.slice/supervisor.service/child')):
            with self.subTest(key=key):
                previous = self.reader.units['writer.service'][key]
                self.reader.units['writer.service'][key] = value
                with self.assertRaises(RuntimeError):
                    self.backend.inspect(1)
                self.reader.units['writer.service'][key] = previous

    def test_jobs_identity_and_errors(self):
        for jobs in ('42 writer.service start waiting\n', 'malformed\n'):
            self.reader.jobs = jobs
            with self.assertRaises(RuntimeError):
                self.backend.inspect(1)
        self.reader.jobs = ''
        self.backend.inspect(1)
        self.reader.identity = (1, 3)
        with self.assertRaises(RuntimeError):
            self.backend.inspect(1)
        def fail(*args):
            raise subprocess.TimeoutExpired('systemctl', 1)
        self.reader.run = fail
        with self.assertRaises(subprocess.TimeoutExpired):
            self.backend.assert_control(1)


if __name__ == '__main__':
    unittest.main()
