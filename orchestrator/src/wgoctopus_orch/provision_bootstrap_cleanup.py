"""Conservative, offline authorized_keys cleanup planning; performs no writes."""

import shlex

import asyncssh

from .provision_cleanup_core import CleanupRefused


def key_identity(value):
    try:
        key = asyncssh.import_public_key(value)
        identity = tuple(key.export_public_key().split()[:2])
        if identity[0] not in {b'ssh-ed25519', b'ssh-rsa', b'ecdsa-sha2-nistp256',
                               b'ecdsa-sha2-nistp384', b'ecdsa-sha2-nistp521'}:
            raise CleanupRefused('unsupported public key type')
        return identity
    except (ValueError, asyncssh.KeyImportError) as exc:
        raise CleanupRefused('invalid public key') from exc


def plan_key_removal(content, bootstrap_key, management_key, *, intent_recorded=False):
    """Return preserved bytes and outcome, refusing malformed or ambiguous input."""
    identity = key_identity(bootstrap_key)
    if identity == key_identity(management_key):
        raise CleanupRefused('management key shares bootstrap identity')
    lines = content.splitlines(keepends=True)
    matches = []
    for index, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith(b'#'):
            continue
        try:
            fields = shlex.split(line.decode('utf-8'), comments=False)
        except (UnicodeDecodeError, ValueError) as exc:
            raise CleanupRefused('malformed authorized_keys line') from exc
        # Option grammar is deliberately unsupported rather than parsed approximately.
        if fields and not fields[0].startswith(('ssh-', 'ecdsa-', 'sk-')):
            raise CleanupRefused('unsupported authorized_keys options')
        parsed = []
        for offset in (0, 1):
            if len(fields) >= offset + 2:
                try:
                    parsed.append(key_identity(' '.join(fields[offset:offset + 2])))
                except CleanupRefused:
                    pass
        if len(parsed) != 1:
            raise CleanupRefused('malformed or ambiguous authorized_keys line')
        if parsed[0] == identity:
            matches.append(index)
    if len(matches) > 1:
        raise CleanupRefused('duplicate bootstrap key entries')
    if not matches:
        if not intent_recorded:
            raise CleanupRefused('bootstrap key absent without prior durable intent')
        return content, 'already_absent'
    del lines[matches[0]]
    return b''.join(lines), 'remove'
