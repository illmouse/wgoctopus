"""Direct binary and state update for an immutable node."""
import fcntl
import hashlib
import os
import shlex
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

UNIT = 'wgoctopus-agent.service'
ENV = '/etc/wgoctopus/agent.env'
TOKEN = '/etc/wgoctopus/agent.token'


def systemctl(action):
    subprocess.run(['/usr/bin/systemctl', action, UNIT], check=True, timeout=60,
                   stdin=subprocess.DEVNULL, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})


def install(source, destination, mode):
    fd, temporary = tempfile.mkstemp(prefix='.wgoctopus-copy-', dir=os.path.dirname(destination))
    try:
        with os.fdopen(fd, 'wb') as target, open(source, 'rb') as src:
            shutil.copyfileobj(src, target)
            target.flush()
            os.fchmod(target.fileno(), mode)
            os.fsync(target.fileno())
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def ready(timeout=60):
    env = {}
    with open(ENV, encoding='utf-8') as config:
        for line in config:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            key, sep, value = line.partition('=')
            if not sep:
                raise ValueError('invalid agent environment')
            parts = shlex.split(value, comments=False)
            if len(parts) > 1:
                raise ValueError('invalid agent environment value')
            env[key] = parts[0] if parts else ''
    listen = env.get('WGOCTOPUS_LISTEN', '')
    if listen.startswith('['):
        host, sep, port = listen[1:].partition(']:')
    else:
        host, sep, port = listen.rpartition(':')
    if not sep or not port.isdecimal():
        raise ValueError('invalid listen address')
    if host in ('', '0.0.0.0'):
        host = '127.0.0.1'
    elif host == '::':
        host = '::1'
    with open(TOKEN, encoding='utf-8') as f:
        token = f.read().strip()
    if not token:
        raise ValueError('empty agent token')
    address = '[' + host + ']' if ':' in host else host
    request = urllib.request.Request('http://' + address + ':' + port + '/readyz',
                                     headers={'Authorization': 'Bearer ' + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with opener.open(request, timeout=1) as response:
                if response.status == 200 and response.read(64).strip() == b'ready':
                    return
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(0.2)
    raise RuntimeError('readiness timed out')


def update(candidate, candidate_state, destination, state, expected):
    if len(expected) != 64 or any(c not in '0123456789abcdefABCDEF' for c in expected):
        raise ValueError('expected SHA-256 must be 64 hexadecimal characters')
    with open(candidate, 'rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != expected.lower():
            raise ValueError('candidate digest mismatch')
    lock_path = os.path.join(state, '.wgoctopus-agent.updater.lock')
    with open(lock_path, 'a+b') as lock:
        os.chmod(lock_path, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        systemctl('stop')
        current_state = os.path.join(state, 'state.json')
        binary_backup = destination + '.previous'
        state_backup = os.path.join(state, 'state.json.previous')
        had_state = os.path.exists(current_state)
        try:
            install(destination, binary_backup, 0o755)
            if had_state:
                install(current_state, state_backup, 0o600)
            elif os.path.exists(state_backup):
                os.unlink(state_backup)
        except Exception as failure:
            try:
                systemctl('start')
            except Exception as start_failure:
                raise RuntimeError(f'backup failed: {failure}; restart failed: {start_failure}') from start_failure
            raise
        try:
            install(candidate, destination, 0o755)
            install(candidate_state, current_state, 0o600)
            systemctl('start')
            ready()
        except Exception as failure:
            try:
                systemctl('stop')
                install(binary_backup, destination, 0o755)
                if had_state:
                    install(state_backup, current_state, 0o600)
                elif os.path.exists(current_state):
                    os.unlink(current_state)
                systemctl('start')
            except Exception as rollback_failure:
                raise RuntimeError(f'update failed: {failure}; rollback failed: {rollback_failure}') from rollback_failure
            raise RuntimeError(f'update failed; previous version started: {failure}') from failure
        os.unlink(binary_backup)
        if had_state:
            os.unlink(state_backup)
