"""Fail-closed stopped-service evidence; callers must hold the update lock."""
import ctypes
import json
import os
import subprocess

UNIT = 'wgoctopus-agent.service'
CGROUP_ROOT = '/sys/fs/cgroup'
CGROUP2_SUPER_MAGIC = 0x63677270
PROPERTIES = {
    'LoadState': 'loaded', 'ActiveState': 'inactive', 'SubState': 'dead',
    'MainPID': '0', 'ControlPID': '0', 'Job': '', 'KillMode': 'control-group',
    'ControlGroup': '', 'Slice': 'system.slice', 'NeedDaemonReload': 'no',
    'FragmentPath': '/etc/systemd/system/wgoctopus-agent.service',
    'DropInPaths': '', 'User': 'root', 'Type': 'simple',
    'StateDirectory': 'wgoctopus',
    'Environment': '',
    'EnvironmentFiles': '/etc/wgoctopus/agent.env (ignore_errors=no)',
}


def require_stopped(systemctl='/usr/bin/systemctl', cgroup_root=CGROUP_ROOT,
                    timeout=5, verify_mount=True, busctl='/usr/bin/busctl'):
    result = subprocess.run(
        [systemctl, 'show', UNIT, '--no-pager', '--all',
         '--property=' + ','.join(PROPERTIES)],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=True, text=True, encoding='utf-8', errors='strict',
        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
    )
    properties = {}
    for line in result.stdout.splitlines():
        key, sep, value = line.partition('=')
        if not sep or key not in PROPERTIES or key in properties:
            raise ValueError('unexpected systemctl properties')
        properties[key] = value
    if set(properties) != set(PROPERTIES):
        raise ValueError('missing systemctl properties')
    for key, expected in PROPERTIES.items():
        if properties[key] != expected:
            raise ValueError('service is not verifiably stopped or configured')

    # systemctl show omits empty command arrays even with --all.
    for key in ('ExecStartEx', 'ExecStartPreEx', 'ExecStartPostEx', 'ExecStopEx', 'ExecStopPostEx'):
        result = subprocess.run(
            [busctl, '--json=short', 'get-property', 'org.freedesktop.systemd1',
             '/org/freedesktop/systemd1/unit/wgoctopus_2dagent_2eservice',
             'org.freedesktop.systemd1.Service', key],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout, check=True, text=True, encoding='utf-8', errors='strict',
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
        )
        obj = json.loads(result.stdout)
        if not isinstance(obj, dict) or set(obj) != {'type', 'data'} or obj['type'] != 'a(sasasttttuii)':
            raise ValueError('unexpected command property')
        data = obj['data']
        if key != 'ExecStartEx':
            if data != []:
                raise ValueError('unexpected effective ' + key)
        elif (not isinstance(data, list) or len(data) != 1
              or not isinstance(data[0], list) or len(data[0]) != 10
              or data[0][:2] != ['/usr/bin/python3',
                  ['/usr/bin/python3', '/usr/local/libexec/wgoctopus/launch-agent.py']]
              or data[0][2] != []
              or any(type(n) is not int or n < 0 for n in data[0][3:8])
              or any(type(n) is not int for n in data[0][8:])):
            raise ValueError('unexpected effective ExecStart')

    root = os.open(cgroup_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if verify_mount:
            # Linux statfs starts with a native long f_type. Oversize the buffer.
            buf = ctypes.create_string_buffer(256)
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.fstatfs(root, ctypes.byref(buf)) != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
            if ctypes.c_long.from_buffer(buf).value != CGROUP2_SUPER_MAGIC:
                raise ValueError('cgroup v2 required')
        slice_fd = os.open('system.slice', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
        try:
            try:
                unit_fd = os.open(UNIT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=slice_fd)
            except FileNotFoundError:
                return
            try:
                fd = os.open('cgroup.events', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=unit_fd)
                try:
                    data = os.read(fd, 4097)
                finally:
                    os.close(fd)
                lines = data.splitlines()
                populated = [line for line in lines if line.startswith(b'populated ')]
                if len(data) > 4096 or populated != [b'populated 0']:
                    raise ValueError('cgroup is not verifiably empty')
            finally:
                os.close(unit_fd)
        finally:
            os.close(slice_fd)
    finally:
        os.close(root)
