"""Unwired supervisor composition and deliberately unavailable CLI preflight.

No production authority implementations exist. The interfaces express obligations,
not proof: supplying an implementation does not make it trustworthy.
"""
import abc
import argparse
import os
import sys

import offline_state
import transaction_supervisor
import update_lock
import trusted_state_check


class WriterAuthority(abc.ABC):
    """Continuously exclude external starts and fence all writers on stop."""
    @abc.abstractmethod
    def stop_all(self):
        """Stop and prove absence of all writers, including survivors."""

    @abc.abstractmethod
    def start_stable(self, generation):
        """Start and verify the specified stable generation."""


class ValidationAuthority(abc.ABC):
    """Independently authenticate releases and validate exact state."""
    @abc.abstractmethod
    def validate_recovery(self, generation):
        """Raise unless the named generation is trusted and safe to start."""


def release_checker(releases_directory):
    """Validate the exact state using the digest-named cooperative release."""
    def check(release, data):
        transaction_supervisor._generation({'release': release, 'state': 'check'})
        directory = update_lock.open_directory(releases_directory)
        try:
            update_lock.verify(directory, directory=True)
            fd = os.open(release, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            try:
                trusted_state_check.validate(fd, release, data, contract_identity='wgoctopus-check-state-v1')
            finally:
                os.close(fd)
        finally:
            os.close(directory)
    return check


class GenerationStateValidation:
    """Connect selected state bytes to an independently supplied checker.

    The caller must fence writers and protect the root and its ancestors through
    publication and start. checker(release, bytes_or_none) returns None on
    success and raises on failure; any other result is rejected.
    Generations are private state directories, not durable_state archives.
    This adapter supplies no trusted checker or release authority.
    """
    def __init__(self, generations_directory, checker):
        if not callable(checker):
            raise ValueError('checker required')
        self.generations_directory = generations_directory
        self.checker = checker

    def validate_recovery(self, generation):
        transaction_supervisor._generation(generation)
        parent = update_lock.open_directory(self.generations_directory)
        try:
            update_lock.verify(parent, directory=True)
            fd = os.open(generation['state'], os.O_RDONLY | os.O_DIRECTORY |
                         os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                update_lock.verify(fd, directory=True)
                data = offline_state.read_bytes(fd)
                if self.checker(generation['release'], data) is not None:
                    raise ValueError('invalid checker result')
            finally:
                os.close(fd)
        finally:
            os.close(parent)


def supervise(lock_directory, manifest_directory, writers, validation, callback):
    raise RuntimeError("supervision unavailable: shared update session required")


def main(argv=None):
    parser = argparse.ArgumentParser(description='Unavailable supervisor preflight; does not update or start an agent')
    parser.add_argument('command', choices=['preflight'])
    parser.parse_args(argv)
    print('preflight failed: production writer and trusted validation authorities are unavailable; no update performed', file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
