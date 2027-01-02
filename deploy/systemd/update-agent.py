#!/usr/bin/env python3
"""Stage, finish, or roll back an offline candidate."""
import argparse
import contextlib
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile

from update_lock import acquire, require_no_marker, MARKER
from stopped_guard import require_stopped
import rollback_state
import recover_update
STATE_DIRECTORY = '/var/lib/wgoctopus'
DESTINATION = '/usr/local/bin/wgoctopus-agent'


def regular(fd):
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise ValueError('expected a regular file')


def copy(source, target, digest=None):
    while True:
        chunk = os.read(source, 1024 * 1024)
        if not chunk:
            break
        if digest is not None:
            digest.update(chunk)
        view = memoryview(chunk)
        while view:
            n = os.write(target, view)
            if not n:
                raise OSError('short write')
            view = view[n:]


def stage(candidate, destination, state, expected, session=None):
    if destination != DESTINATION or state != STATE_DIRECTORY:
        raise ValueError('destination and state directory must match the service')
    _stage(candidate, destination, state, expected, session)


def _stage(candidate, destination, state, expected, session=None):
    if not re.fullmatch(r'[0-9a-fA-F]{64}', expected):
        raise ValueError('expected SHA-256 must be 64 hexadecimal characters')
    destdir, name = os.path.split(os.path.abspath(destination))
    if not name or name in ('.', '..'):
        raise ValueError('invalid destination')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    owned = session is None
    sfd, lockfd = acquire(state) if owned else session
    dfd = None
    temp = None
    marker_temp = None
    backup_temp = None
    try:
        require_stopped()
        dfd = os.open(destdir, flags)
        require_no_marker(sfd)
        cfd = os.open(candidate, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            regular(cfd)
            old = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
            try:
                regular(old)
                tfd, temp = tempfile.mkstemp(prefix='.wgoctopus-candidate-', dir=destdir)
                try:
                    digest = hashlib.sha256()
                    copy(cfd, tfd, digest)
                    if digest.hexdigest() != expected.lower():
                        raise ValueError('candidate digest mismatch')
                    os.fchown(tfd, 0, 0)
                    os.fchmod(tfd, 0o755)
                    os.fsync(tfd)
                finally:
                    os.close(tfd)
                # Never overwrite a potentially meaningful previous binary.
                pfd, backup_temp = tempfile.mkstemp(prefix='.wgoctopus-backup-', dir=destdir)
                try:
                    copy(old, pfd)
                    os.fchown(pfd, 0, 0)
                    os.fchmod(pfd, 0o755)
                    os.fsync(pfd)
                finally:
                    os.close(pfd)
                os.link(backup_temp, name + '.previous', dst_dir_fd=dfd, follow_symlinks=False)
                os.unlink(backup_temp)
                backup_temp = None
                os.fsync(dfd)
            finally:
                os.close(old)
        finally:
            os.close(cfd)
        rollback_state.create(sfd)
        # Publish a complete, synced marker without overwriting an existing one.
        mfd, marker_temp = tempfile.mkstemp(prefix='.wgoctopus-pending-', dir=state)
        try:
            data = (f'candidate_sha256={expected.lower()}\ndestination={destination}\n').encode()
            while data:
                n = os.write(mfd, data)
                if not n:
                    raise OSError('short marker write')
                data = data[n:]
            os.fsync(mfd)
        finally:
            os.close(mfd)
        os.link(marker_temp, MARKER, dst_dir_fd=sfd, follow_symlinks=False)
        os.unlink(marker_temp)
        marker_temp = None
        os.fsync(sfd)
        os.replace(temp, name, dst_dir_fd=dfd)
        temp = None
        os.fsync(dfd)
    finally:
        try:
            for path, directory_fd in ((backup_temp, dfd), (marker_temp, sfd), (temp, dfd)):
                if path is not None:
                    try:
                        os.unlink(path)
                    except FileNotFoundError:
                        pass
                    finally:
                        os.fsync(directory_fd)
        finally:
            try:
                if dfd is not None:
                    os.close(dfd)
            finally:
                try:
                    if owned:
                        os.close(lockfd)
                finally:
                    if owned:
                        os.close(sfd)


def rollback(destination, state, session=None):
    owned = session is None
    sfd, lockfd = acquire(state) if owned else session
    try:
        require_stopped()
        recover_update.rollback(destination, state, (sfd, lockfd))
    finally:
        if owned:
            os.close(lockfd)
            os.close(sfd)


def start_service():
    subprocess.run(['/usr/bin/systemctl', 'start', 'wgoctopus-agent.service'],
                   check=True, timeout=60, stdin=subprocess.DEVNULL,
                   env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('update', help='stage, verify, and start the service')
    p.add_argument('candidate')
    p.add_argument('--destination', required=True)
    p.add_argument('--state-directory', required=True)
    p.add_argument('--sha256', required=True, help='digest obtained through a trusted channel')
    p.add_argument('--configuration', required=True, help='complete candidate state.json')
    p = sub.add_parser('stage')
    p.add_argument('candidate')
    p.add_argument('--destination', required=True)
    p.add_argument('--state-directory', required=True)
    p.add_argument('--sha256', required=True, help='digest obtained through a trusted channel')
    p = sub.add_parser('finish', help='verify a staged update before completion')
    p.add_argument('--destination', required=True)
    p.add_argument('--state-directory', required=True)
    p = sub.add_parser('rollback', help='restore the previous binary and state snapshot')
    p.add_argument('--destination', required=True)
    p.add_argument('--state-directory', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'update':
            if args.destination != DESTINATION or args.state_directory != STATE_DIRECTORY:
                raise ValueError('destination and state directory must match the service')
            from direct_update import update
            update(args.candidate, args.configuration, args.destination, args.state_directory, args.sha256)
        elif args.command == 'stage':
            stage(args.candidate, args.destination, args.state_directory, args.sha256)
        elif args.command == 'rollback':
            rollback(args.destination, args.state_directory)
        else:
            if args.destination != DESTINATION or args.state_directory != STATE_DIRECTORY:
                raise ValueError('destination and state directory must match the service')
            from finish_stage import finish
            finish(args.destination, args.state_directory)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'{args.command} failed: {exc}; inspect files before retrying', file=sys.stderr)
        return 1
    if args.command == 'update':
        print('update completed; service start requested')
    elif args.command == 'stage':
        print('candidate staged; transaction unfinished, startup remains blocked')
    elif args.command == 'rollback':
        print('previous binary and state restored; pending cleared; service remains stopped')
    else:
        print('trial ready; update completed, service remains stopped')
    return 0


if __name__ == '__main__':
    sys.exit(main())
