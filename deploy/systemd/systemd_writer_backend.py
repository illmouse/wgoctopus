"""Unwired systemd observations; lifecycle authority is deliberately unavailable.

Read-only checks cannot establish continuous exclusive control: systemd exposes
no atomic reservation preventing another authorized client from scheduling a
job or changing a unit between observations. Never use this probe as a fence.
"""
import os
import re
import subprocess


class SystemctlReader:
    def run(self, args, timeout):
        return subprocess.run(['systemctl', '--system', '--no-pager', *args],
                              check=True, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, timeout=timeout).stdout

    def populated(self, path):
        # Walk beneath the cgroup v2 mount without following symlinks.
        parts = path.split('/')[1:]
        if not path.startswith('/') or not parts or any(p in ('', '.', '..') for p in parts):
            raise RuntimeError('invalid cgroup path')
        fd = os.open('/sys/fs/cgroup', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            st = os.fstat(fd)
            events_fd = os.open('cgroup.events', os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            with os.fdopen(events_fd, encoding='ascii') as events:
                lines = events.read(4097)
            if len(lines) > 4096:
                raise RuntimeError('oversized cgroup.events')
            found = [line.split() for line in lines.splitlines() if line.split()[:1] == ['populated']]
            if len(found) != 1 or len(found[0]) != 2 or found[0][1] not in ('0', '1'):
                raise RuntimeError('missing or ambiguous populated')
            return (st.st_dev, st.st_ino), found[0][1] == '1'
        finally:
            os.close(fd)


class SystemdWriterBackend:
    """Probe the proposed units, but refuse all lifecycle operations.

    The injected reader is for response tests, not evidence about systemd.
    Both names must be fixed service names, not aliases or templates.
    """
    def __init__(self, supervisor_unit, writer_unit, reader=None):
        for name in (supervisor_unit, writer_unit):
            if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]+\.service', name):
                raise ValueError('invalid service unit name')
        if supervisor_unit == writer_unit:
            raise ValueError('writer and supervisor must be separate units')
        self.supervisor_unit = supervisor_unit
        self.writer_unit = writer_unit
        self.reader = reader if reader is not None else SystemctlReader()
        self._identity = None

    def _properties(self, unit, timeout):
        text = self.reader.run(['show', unit], timeout)
        result = {}
        for line in text.splitlines():
            key, sep, value = line.partition('=')
            if not sep or not key or key in result:
                raise RuntimeError('malformed systemd properties')
            result[key] = value
        required = ('Id', 'LoadState', 'ActiveState', 'ControlGroup', 'Restart', 'Delegate', 'Transient', 'Job')
        if any(key not in result for key in required):
            raise RuntimeError('missing systemd properties')
        if result['Id'] != unit or result['LoadState'] != 'loaded':
            raise RuntimeError('unit identity or load state changed')
        return result

    def inspect(self, timeout):
        supervisor = self._properties(self.supervisor_unit, timeout)
        writer = self._properties(self.writer_unit, timeout)
        if (supervisor['ActiveState'] != 'active' or supervisor['Restart'] != 'no' or
                writer['Restart'] != 'no' or writer['Transient'] != 'yes' or
                writer['Delegate'] != 'no'):
            raise RuntimeError('unit configuration not proven safe')
        parent, child = supervisor['ControlGroup'], writer['ControlGroup']
        if not parent.startswith('/') or not child.startswith('/') or parent == child or parent.startswith(child + '/') or child.startswith(parent + '/'):
            raise RuntimeError('cgroups are not separate')
        if supervisor['Job'] or writer['Job']:
            raise RuntimeError('unit has an outstanding job')
        # ListJobs is a second observation, not an atomic exclusion of future jobs.
        jobs = self.reader.run(['list-jobs', '--plain', '--no-legend'], timeout)
        for line in jobs.splitlines():
            fields = line.split()
            if len(fields) != 4 or not fields[0].isdigit():
                raise RuntimeError('malformed job listing')
            if fields[1] in (self.supervisor_unit, self.writer_unit):
                raise RuntimeError('unit has an outstanding job')
        identity, populated = self.reader.populated(child)
        observed = (writer['Id'], child, identity)
        if self._identity is not None and observed != self._identity:
            raise RuntimeError('writer cgroup identity changed')
        self._identity = observed
        return {'active_state': writer['ActiveState'], 'job': None, 'populated': populated}

    def assert_control(self, timeout):
        # Observations are useful diagnostics, but cannot prove exclusive authority.
        self.inspect(timeout)
        return False

    def stop(self, timeout):
        raise RuntimeError('exclusive systemd authority is not established')

    def start(self, generation, timeout):
        raise RuntimeError('exclusive systemd authority is not established')
