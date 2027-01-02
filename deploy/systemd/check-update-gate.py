#!/usr/bin/env python3
"""Refuse agent startup if an update transaction needs investigation."""
import os
import sys


def check(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            os.stat('.wgoctopus-agent.pending', dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return 0
        print('unfinished update: operator investigation required', file=sys.stderr)
        return 1
    finally:
        os.close(fd)


def main():
    if len(sys.argv) != 2:
        print('usage: check-update-gate.py STATE_DIRECTORY', file=sys.stderr)
        return 1
    try:
        return check(sys.argv[1])
    except OSError as exc:
        print(f'cannot verify update gate: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
