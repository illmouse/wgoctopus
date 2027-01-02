#!/usr/bin/env python3
"""Serialize the update gate through exec of the fixed agent."""
import os
import sys

from update_lock import acquire, open_directory, verify, verify_identity

STATE = '/var/lib/wgoctopus'
AGENT = '/usr/local/bin/wgoctopus-agent'


def generation_state(directory, state):
    if directory != STATE or not state or not os.path.isabs(state) or os.path.normpath(state) != state:
        raise ValueError('invalid managed state directory')
    parts = os.path.relpath(state, directory).split(os.sep)
    if len(parts) != 2 or parts[0] != 'generations' or parts[1] in ('', '.', '..'):
        raise ValueError('state must be a direct generation directory')
    fd = open_directory(directory)
    try:
        verify(fd, directory=True)
        for part in parts:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            verify(fd, directory=True)
    finally:
        os.close(fd)
    return state


def launch():
    inherited = os.environ.get('WGOCTOPUS_UPDATE_LOCK_FD')
    if inherited is None:
        sfd, lockfd = acquire(STATE)
    else:
        lockfd = int(inherited)
        if lockfd < 3 or str(lockfd) != inherited:
            raise ValueError('invalid inherited update lock descriptor')
        directory = os.environ.get('WGOCTOPUS_UPDATE_LOCK_DIR', STATE)
        sfd = open_directory(directory)
        try:
            verify(sfd, directory=True)
            verify(lockfd)
            verify_identity(sfd, lockfd)
            with open('/proc/self/fdinfo/%d' % lockfd, encoding='ascii') as info:
                if not any(' FLOCK  ADVISORY  WRITE ' in line for line in info if line.startswith('lock:')):
                    raise ValueError('inherited descriptor does not hold exclusive lock')
        except BaseException:
            os.close(sfd)
            os.close(lockfd)
            raise
    try:
        state = os.environ.get('WGOCTOPUS_STATE_DIR') if inherited is not None else STATE
        if state != STATE:
            state = generation_state(directory, state)
        for key in ('WGOCTOPUS_UPDATE_LOCK_DIR', 'WGOCTOPUS_UPDATE_LOCK_FD', 'WGOCTOPUS_STATE_DIR'):
            os.environ.pop(key, None)
        os.environ['WGOCTOPUS_UPDATE_LOCK_FD'] = str(lockfd)
        if inherited is not None and state != STATE:
            os.environ['WGOCTOPUS_UPDATE_LOCK_DIR'] = directory
        os.set_inheritable(lockfd, True)
        os.execv(AGENT, [AGENT, '--token-file=/etc/wgoctopus/agent.token', '--state-dir=' + state])
    finally:
        os.environ.pop('WGOCTOPUS_UPDATE_LOCK_FD', None)
        os.environ.pop('WGOCTOPUS_UPDATE_LOCK_DIR', None)
        os.close(lockfd)
        os.close(sfd)


def main():
    try:
        launch()
    except (OSError, ValueError) as exc:
        print(f'agent launch refused: {exc}', file=sys.stderr)
        return 78


if __name__ == '__main__':
    sys.exit(main())
