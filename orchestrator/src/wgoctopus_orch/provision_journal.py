"""Root-owned, locked provisioning journal storage primitive."""

import fcntl
import json
import os
import re
import secrets
import stat
from contextlib import contextmanager

_LIMIT = 131072
_FLAGS = os.O_CLOEXEC | os.O_NOFOLLOW


def _check(fd, directory=False, exact=False):
    info = os.fstat(fd)
    try:
        attrs = os.listxattr(fd)
    except (OSError, AttributeError) as exc:
        raise PermissionError("cannot inspect journal ACLs") from exc
    if any(name.startswith("system.posix_acl_") for name in attrs):
        raise PermissionError("journal ACLs are unsupported")
    if info.st_uid != 0 or (not directory and info.st_nlink != 1):
        raise PermissionError("untrusted owner or link count")
    if directory:
        valid = stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022
        valid = valid and (not exact or stat.S_IMODE(info.st_mode) == 0o700)
    else:
        valid = stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
    if not valid:
        raise PermissionError("unsafe journal permissions or file type")


def _open_directory(path):
    if not os.path.isabs(path) or path == "/":
        raise ValueError("state directory must be an absolute non-root path")
    parts = path.split("/")[1:]
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("invalid state directory path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | _FLAGS)
    try:
        _check(fd, directory=True)
        for index, part in enumerate(parts):
            final = index == len(parts) - 1
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not final:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _FLAGS, dir_fd=fd)
            try:
                _check(child, directory=True, exact=final)
                if final:
                    os.fsync(fd)
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


class Journal:
    def __init__(self, fd, name):
        self._fd = fd
        self._name = name + ".json"

    def load(self):
        try:
            fd = os.open(self._name, os.O_RDONLY | os.O_NONBLOCK | _FLAGS, dir_fd=self._fd)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            _check(stream.fileno())
            data = stream.read(_LIMIT + 1)
            # A previous store may have renamed the entry before its sync failed.
            os.fsync(stream.fileno())
            os.fsync(self._fd)
        if len(data) > _LIMIT:
            raise ValueError("journal exceeds size limit")
        value = json.loads(data.decode("utf-8"))
        if not isinstance(value, dict):
            raise TypeError("journal must be an object")
        return value

    def store(self, value):
        if not isinstance(value, dict):
            raise TypeError("journal must be an object")
        data = json.dumps(value, allow_nan=False).encode("utf-8")
        if len(data) > _LIMIT:
            raise ValueError("journal exceeds size limit")
        # Validate any existing entry before replacing it.
        try:
            fd = os.open(self._name, os.O_RDONLY | os.O_NONBLOCK | _FLAGS, dir_fd=self._fd)
        except FileNotFoundError:
            pass
        else:
            try:
                _check(fd)
            finally:
                os.close(fd)
        temp = ".tmp-" + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FLAGS, 0o600, dir_fd=self._fd)
        try:
            with os.fdopen(fd, "wb") as stream:
                _check(stream.fileno())
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, self._name, src_dir_fd=self._fd, dst_dir_fd=self._fd)
            os.fsync(self._fd)
        finally:
            try:
                os.unlink(temp, dir_fd=self._fd)
            except FileNotFoundError:
                pass


@contextmanager
def open_journal(state_directory, account):
    """Lock the state directory and yield an account journal."""
    if not isinstance(account, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", account):
        raise ValueError("invalid account identifier")
    directory = _open_directory(os.fspath(state_directory))
    try:
        lock = os.open(".lock", os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | _FLAGS, 0o600, dir_fd=directory)
        try:
            _check(lock)
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield Journal(directory, account)
        finally:
            os.close(lock)
    finally:
        os.close(directory)
