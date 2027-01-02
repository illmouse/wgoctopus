"""Run the staged agent and complete the update after readiness."""
import os
import re
import stat
import shlex
import signal
import subprocess
import time
import urllib.error
import urllib.request

import rollback_state
import stopped_guard
import trusted_state_check
import update_lock


def run_trial(destination, state, sfd, lockfd, marker_stat, timeout=60):
    # Match the installed service's environment and token-file arguments.
    env = dict(os.environ)
    with open('/etc/wgoctopus/agent.env', encoding='utf-8') as config:
        for line in config:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            key, sep, value = line.partition('=')
            if not sep or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', key):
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
    with open('/etc/wgoctopus/agent.token', encoding='utf-8') as token_file:
        token = token_file.read().strip()
    if not token:
        raise ValueError('empty agent token')
    marker = os.open(update_lock.MARKER, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=sfd)
    try:
        if trusted_state_check._identity(os.fstat(marker)) != trusted_state_check._identity(marker_stat):
            raise ValueError('pending marker changed before trial')
        env.pop('WGOCTOPUS_UPDATE_LOCK_DIR', None)
        env['WGOCTOPUS_UPDATE_LOCK_FD'] = str(lockfd)
        env['WGOCTOPUS_TRIAL_MARKER_FD'] = str(marker)
        process = subprocess.Popen([destination, '--token-file=/etc/wgoctopus/agent.token', '--state-dir=' + state],
                                   env=env, pass_fds=(lockfd, marker), start_new_session=True)
        try:
            address = '[' + host + ']' if ':' in host else host
            request = urllib.request.Request('http://' + address + ':' + port + '/readyz',
                                             headers={'Authorization': 'Bearer ' + token})
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.monotonic() + timeout
            while True:
                if process.poll() is not None:
                    raise RuntimeError('trial agent exited before readiness')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError('trial readiness timed out')
                try:
                    with opener.open(request, timeout=min(remaining, 1)) as response:
                        if response.status == 200 and response.read(64).strip() == b'ready':
                            if process.poll() is not None:
                                raise RuntimeError('trial agent exited after readiness')
                            break
                except (urllib.error.URLError, TimeoutError, OSError):
                    pass
                time.sleep(min(0.2, max(0, deadline - time.monotonic())))
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise RuntimeError('trial did not stop cleanly')
        if process.returncode != 0:
            raise RuntimeError('trial agent shutdown failed')
    finally:
        os.close(marker)


def finish(destination, state, session=None):
    owned = session is None
    sfd, lockfd = update_lock.acquire(state) if owned else session
    try:
        stopped_guard.require_stopped()
        fd = os.open(update_lock.MARKER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=sfd)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_gid != 0
                    or st.st_nlink != 1 or st.st_size > 4096):
                raise ValueError('unsafe pending marker')
            data = os.read(fd, 4097)
            named = os.stat(update_lock.MARKER, dir_fd=sfd, follow_symlinks=False)
            if len(data) != st.st_size or trusted_state_check._identity(st) != trusted_state_check._identity(os.fstat(fd)) or trusted_state_check._identity(st) != trusted_state_check._identity(named):
                raise ValueError('pending marker changed')
        finally:
            os.close(fd)
        match = re.fullmatch(rb'candidate_sha256=([0-9a-f]{64})\ndestination=([^\n]+)\n', data)
        if not match or os.fsencode(destination) != match.group(2):
            raise ValueError('invalid pending marker or destination')
        binary = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            _, digest = trusted_state_check._digest(binary)
            if digest != match.group(1).decode('ascii'):
                raise ValueError('staged candidate digest mismatch')
        finally:
            os.close(binary)
        rollback_state.load(sfd)
        run_trial(destination, state, sfd, lockfd, st)
        current = os.stat(update_lock.MARKER, dir_fd=sfd, follow_symlinks=False)
        if trusted_state_check._identity(st) != trusted_state_check._identity(current):
            raise ValueError('pending marker changed during trial')
        os.unlink(update_lock.MARKER, dir_fd=sfd)
        os.fsync(sfd)
    finally:
        if owned:
            try:
                os.close(lockfd)
            finally:
                os.close(sfd)
