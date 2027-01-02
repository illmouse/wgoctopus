"""Offline state generations, not an update or a complete rollback protocol.

Only state.json is supported; uncertainty, Hop recovery and unknown files are
refused. Generations are immutable inputs to a future supervisor. Callers must
serialize systemd starts/configuration and all non-agent writers throughout.
The update lock alone does not provide that serialization. No in-place restore
is provided: restore creates another independent generation.
"""
import ctypes
import hashlib
import json
import os
import re
import secrets

import offline_state
import stopped_guard
import update_lock


def _name(name):
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', name) or name.startswith('tmp_'):
        raise ValueError('invalid generation name')


def _read(fd, name, limit):
    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    try:
        update_lock.verify(f)
        st = os.fstat(f)
        if st.st_nlink != 1 or st.st_size > limit:
            raise ValueError('unsafe file')
        chunks = []
        remaining = limit + 1
        while remaining:
            chunk = os.read(f, min(remaining, 1048576))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b''.join(chunks)
        after = os.fstat(f)
        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if len(data) > limit or identity(st) != identity(after) or identity(after) != identity(current):
            raise ValueError('file changed or too large')
        return data
    finally:
        os.close(f)


def _write(fd, name, data):
    f = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
    try:
        os.fchmod(f, 0o600)
        view = memoryview(data)
        while view:
            n = os.write(f, view)
            if n <= 0:
                raise OSError('short write')
            view = view[n:]
        os.fsync(f)
    finally:
        os.close(f)


def _require_trusted_state_check(data):
    # Provenance and descriptor-bound execution are not integrated yet.
    raise RuntimeError('trusted old-release --check-state integration unavailable')


def _valid_state(data):
    try:
        obj = json.loads(data, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid constant')))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError('invalid state JSON') from exc
    if not isinstance(obj, dict):
        raise ValueError('invalid state JSON object')


def _open_generation(parent, name):
    _name(name)
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        update_lock.verify(fd, directory=True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _load(parent, name):
    fd = _open_generation(parent, name)
    try:
        entries = set(os.listdir(fd))
        if entries not in ({'manifest.json'}, {'manifest.json', 'state.json'}):
            raise ValueError('incomplete or unexpected generation')
        raw = _read(fd, 'manifest.json', 1024)
        try:
            manifest = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError('invalid generation manifest') from exc
        if not isinstance(manifest, dict) or set(manifest) != {'version', 'sha256'} or type(manifest['version']) is not int or manifest['version'] != 1:
            raise ValueError('invalid generation manifest')
        digest = manifest['sha256']
        if digest is None and entries == {'manifest.json'}:
            _require_trusted_state_check(None)
            return None
        if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest) or 'state.json' not in entries:
            raise ValueError('invalid generation manifest')
        data = _read(fd, 'state.json', offline_state.MAX_STATE_BYTES)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('generation corrupted')
        _valid_state(data)
        _require_trusted_state_check(data)
        return data
    finally:
        os.close(fd)


def _require_no_orphan_temps(parent):
    if any(entry.startswith('tmp_') for entry in os.listdir(parent)):
        raise ValueError('temporary generation requires manual investigation')


class PublicationUncertainError(OSError):
    """The rename succeeded but directory durability is unknown."""


def _publish(parent, name, data):
    _name(name)
    temp = "tmp_" + secrets.token_hex(16)
    os.mkdir(temp, 0o700, dir_fd=parent)
    fd = os.open(temp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    renamed = False
    try:
        update_lock.verify(fd, directory=True)
        if data is not None:
            _write(fd, 'state.json', data)
        digest = None if data is None else hashlib.sha256(data).hexdigest()
        _write(fd, 'manifest.json', json.dumps({'version': 1, 'sha256': digest}, separators=(',', ':')).encode())
        os.fsync(fd)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.renameat2(parent, os.fsencode(temp), parent, os.fsencode(name), 1) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        renamed = True
        try:
            os.fsync(parent)
        except OSError as exc:
            raise PublicationUncertainError(exc.errno, 'published but directory fsync failed', name) from exc
    finally:
        try:
            if not renamed:
                for entry in os.listdir(fd):
                    os.unlink(entry, dir_fd=fd)
                os.rmdir(temp, dir_fd=parent)
        finally:
            os.close(fd)


def snapshot(state_dir, generations_dir, name):
    """Copy state to a fresh generation; callers must stop all writers."""
    _name(name)
    sfd, lock = update_lock.acquire(state_dir)
    try:
        stopped_guard.require_stopped()
        update_lock.require_no_marker(sfd)
        observation = offline_state.snapshot(sfd)
        data = _read(sfd, 'state.json', offline_state.MAX_STATE_BYTES) if observation['present'] else None
        if data is not None:
            _valid_state(data)
            if hashlib.sha256(data).hexdigest() != observation['sha256']:
                raise ValueError('state changed')
        _require_trusted_state_check(data)
        parent = update_lock.open_directory(generations_dir)
        try:
            update_lock.verify(parent, directory=True)
            _require_no_orphan_temps(parent)
            stopped_guard.require_stopped()
            if offline_state.snapshot(sfd) != observation:
                raise ValueError('state changed')
            _publish(parent, name, data)
        finally:
            os.close(parent)
    finally:
        os.close(lock)
        os.close(sfd)


def restore_copy(state_dir, generations_dir, source, destination):
    """Validate a snapshot and restore into a NEW generation, never over live data."""
    _name(source)
    _name(destination)
    sfd, lock = update_lock.acquire(state_dir)
    try:
        stopped_guard.require_stopped()
        update_lock.require_no_marker(sfd)
        parent = update_lock.open_directory(generations_dir)
        try:
            update_lock.verify(parent, directory=True)
            _require_no_orphan_temps(parent)
            data = _load(parent, source)
            stopped_guard.require_stopped()
            _publish(parent, destination, data)
        finally:
            os.close(parent)
    finally:
        os.close(lock)
        os.close(sfd)
