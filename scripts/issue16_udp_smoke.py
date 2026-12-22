#!/usr/bin/env python3
"""Check a patched amneziawg-go binary in disposable namespaces.

Usage: python3 scripts/issue16_udp_smoke.py /absolute/path/to/amneziawg-go
Requires Linux unprivileged user/network/mount namespaces, ip, mount, and /dev/net/tun.
The binary must be built from the Dockerfile's pinned source and patch.
"""
import os
import socket
import subprocess
import sys
import time


def command(*args):
    subprocess.run(args, check=True)


def uapi(text):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(4)
        sock.connect('/run/amneziawg/smoke0.sock')
        sock.sendall(text.encode())
        data = b''
        while b'\n\n' not in data:
            part = sock.recv(65536)
            if not part:
                break
            data += part
    result = data.decode()
    if 'errno=0\n' not in result:
        raise RuntimeError('UAPI failed: ' + result)
    return result


def inside(binary, original_net, original_mount, original_user):
    for kind, original in [('net', original_net), ('mnt', original_mount), ('user', original_user)]:
        current = os.readlink('/proc/self/ns/' + kind)
        if current == original:
            raise RuntimeError(kind + ' namespace was not isolated')
        print(kind + ' namespace: ' + current, flush=True)
    command('mount', '--make-rprivate', '/')
    command('mount', '-t', 'tmpfs', 'tmpfs', '/run')
    os.mkdir('/run/amneziawg')
    command('ip', 'link', 'set', 'lo', 'up')
    for address in ('192.0.2.1/24', '192.0.2.2/24', '192.0.2.3/24'):
        command('ip', 'addr', 'add', address, 'dev', 'lo')
    print(subprocess.check_output(['ip', '-4', '-br', 'addr'], text=True), flush=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(('192.0.2.3', 0))
        receiver.settimeout(8)
        port = receiver.getsockname()[1]
        for bind, expected in [('192.0.2.1', '192.0.2.1'), ('192.0.2.2', '192.0.2.2'), ('', '192.0.2.1')]:
            env = os.environ.copy()
            env.update(WG_PROCESS_FOREGROUND='1', LOG_LEVEL='error')
            if bind:
                env['WGOCTOPUS_BIND_IP'] = bind
            else:
                env.pop('WGOCTOPUS_BIND_IP', None)
            process = subprocess.Popen([binary, 'smoke0'], env=env)
            try:
                for _ in range(100):
                    if os.path.exists('/run/amneziawg/smoke0.sock'):
                        break
                    if process.poll() is not None:
                        raise RuntimeError('daemon exited before UAPI startup')
                    time.sleep(.05)
                else:
                    raise RuntimeError('daemon UAPI startup timed out')
                command('ip', 'link', 'set', 'smoke0', 'up')
                uapi('set=1\nprivate_key=' + '11' * 32 + '\nlisten_port=0\npublic_key=' +
                     '09' * 32 + '\nendpoint=192.0.2.3:' + str(port) +
                     '\npersistent_keepalive_interval=1\n\n')
                info = uapi('get=1\n\n')
                readback = next((line for line in info.splitlines() if line.startswith('bind_ip=')), None)
                data, peer = receiver.recvfrom(65535)
                print('requested=%s readback=%s packet_source=%s bytes=%s' %
                      (bind or 'cleared', readback, peer[0], len(data)), flush=True)
                if peer[0] != expected or readback != 'bind_ip=' + (bind or '0.0.0.0'):
                    raise RuntimeError('unexpected source or bind readback')
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                for _ in range(100):
                    if not os.path.exists('/run/amneziawg/smoke0.sock'):
                        break
                    time.sleep(.02)
                else:
                    raise RuntimeError('daemon socket was not removed')
    print('PASS', flush=True)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--inside':
        raise SystemExit('internal invocation requires namespace identifiers')
    if len(sys.argv) == 6 and sys.argv[1] == '--inside':
        inside(*sys.argv[2:])
    elif len(sys.argv) == 2:
        binary = os.path.abspath(sys.argv[1])
        original = [os.readlink('/proc/self/ns/' + kind) for kind in ('net', 'mnt', 'user')]
        command('unshare', '-Urmn', sys.executable, os.path.abspath(__file__), '--inside', binary, *original)
    else:
        raise SystemExit(__doc__)
