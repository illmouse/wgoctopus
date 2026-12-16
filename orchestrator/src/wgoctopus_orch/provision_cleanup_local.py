"""Local cleanup wrapper with authorized key planning."""

import base64
import fcntl  # noqa: F401

from . import provision_cleanup_core as core
from . import provision_journal
from .provision_bootstrap_cleanup import (
    CleanupRefused,
    key_identity,
    plan_key_removal,
)


def _run(action, state, account, path, bootstrap_key, management_key):
    identities = [[part.decode('ascii') for part in key_identity(key)]
                  for key in (bootstrap_key, management_key)]

    # The core rechecks the unlocked snapshot while holding the target lock.
    with provision_journal.open_journal(state, account) as journal:
        record = journal.load()
    preimage = postimage = None
    if record is None and action == 'prepare':
        with core._target(path) as (_directory, _name, _info, content):
            preimage = content
        postimage, _ = plan_key_removal(preimage, bootstrap_key, management_key)
    elif record is not None and 'postimage' not in record:
        try:
            preimage = base64.b64decode(record['preimage'], validate=True)
        except (KeyError, TypeError, ValueError) as exc:
            raise CleanupRefused('invalid journal') from exc
        postimage, _ = plan_key_removal(preimage, bootstrap_key, management_key)
    return core._run(action, state, account, path, identities, preimage, postimage)


def prepare(state, account, path, bootstrap_key, management_key):
    return _run('prepare', state, account, path, bootstrap_key, management_key)


def apply(state, account, path, bootstrap_key, management_key):
    return _run('apply', state, account, path, bootstrap_key, management_key)


def rollback(state, account, path, bootstrap_key, management_key):
    return _run('rollback', state, account, path, bootstrap_key, management_key)
