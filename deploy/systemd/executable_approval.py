"""Unwired executable/contract approval; never authorizes execution or restore.

The allowlist is supplied by a separate trusted authority, not a snapshot.
"""
import hashlib
import os
import re
import stat

MAX_EXECUTABLE_BYTES = 256 << 20
_DIGEST = re.compile(r'[0-9a-f]{64}\Z')


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            st.st_mode, st.st_uid, st.st_gid, st.st_nlink)


def verify(executable_fd, contract_identity, trusted_allowlist):
    """Verify an opened regular file against an independent digest/contract pair.

    trusted_allowlist must be a trusted mapping of SHA-256 hex strings to exact
    contract identities. This returns the digest as an observation only: the
    original inode is not protected against subsequent writes.
    """
    if not isinstance(contract_identity, str) or not contract_identity:
        raise ValueError('invalid contract identity')
    if type(trusted_allowlist) is not dict or not trusted_allowlist:
        raise ValueError('trusted allowlist required')
    # Copy before hashing; its provenance and concurrent protection are the caller's
    # responsibility, and no data from the inspected executable is an authority.
    approved = trusted_allowlist.copy()
    if any(not isinstance(d, str) or not _DIGEST.fullmatch(d) or
           not isinstance(c, str) or not c for d, c in approved.items()):
        raise ValueError('invalid trusted allowlist')
    before = os.fstat(executable_fd)
    if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_EXECUTABLE_BYTES:
        raise ValueError('unsafe executable')
    digest = hashlib.sha256()
    offset = 0
    while offset < before.st_size:
        chunk = os.pread(executable_fd, min(1 << 20, before.st_size - offset), offset)
        if not chunk:
            raise ValueError('executable truncated')
        digest.update(chunk)
        offset += len(chunk)
    if _identity(before) != _identity(os.fstat(executable_fd)):
        raise ValueError('executable changed during hashing')
    value = digest.hexdigest()
    if approved.get(value) != contract_identity:
        raise ValueError('executable or contract not approved')
    return value


def apply(*args, **kwargs):
    """Fail closed: neither inode immutability nor execution fencing is proven."""
    raise RuntimeError('execution disabled: executable immutability not established')
