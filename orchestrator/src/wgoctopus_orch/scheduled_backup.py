"""Periodic, bounded retention of online SQLite snapshots."""

import asyncio
import fcntl
import logging
import math
import multiprocessing
import os
import re
import stat
import uuid
from datetime import UTC, datetime, timedelta
from datetime import datetime as real_datetime
from pathlib import Path

from .backup import _fsync, create_backup
from .keystore import data_dir_for

log = logging.getLogger(__name__)
_NAME = r'wgoctopus-[0-9]{8}T[0-9]{12}Z-[0-9a-f]{32}\.db'
_PATTERN = re.compile(_NAME)
_TEMP = r'\.[a-z0-9_]{8}\.tmp(?:-wal|-shm|-journal)?'
_ENTRY = re.compile(rf'\.({_NAME})\.(?:pending|ready)')
_PENDING_TEMP = re.compile(rf'\.\.({_NAME})\.pending{_TEMP}')


def _timestamp(name):
    try:
        return real_datetime.strptime(name[10:32], '%Y%m%dT%H%M%S%fZ').replace(tzinfo=UTC)
    except ValueError:
        return None


def _publish(ready, final):
    # Recovery may see a link whose original directory sync never completed.
    _fsync(ready.parent)
    try:
        os.link(ready, final)
    except FileExistsError:
        if not os.path.samestat(ready.lstat(), final.lstat()):
            raise OSError('conflicting backup destination') from None
    _fsync(ready.parent)
    ready.unlink()
    _fsync(ready.parent)


def _recover(directory):
    for path in list(directory.iterdir()):
        match = _ENTRY.fullmatch(path.name) or _PENDING_TEMP.fullmatch(path.name)
        if not match or not _timestamp(match[1]):
            continue
        if not stat.S_ISREG(path.lstat().st_mode):
            continue
        if path.suffix == '.ready':
            _publish(path, directory / match[1])
        else:
            path.unlink()


def backup_directory(url):
    directory = os.getenv("WGOCTOPUS_BACKUP_DIR")
    return Path(directory).expanduser() if directory else data_dir_for(url) / "backups"


def settings(url):
    directory = backup_directory(url)
    try:
        interval = float(os.getenv("WGOCTOPUS_BACKUP_INTERVAL_SECONDS", "86400"))
        if not math.isfinite(interval) or interval <= 0:
            raise ValueError
    except ValueError:
        raise ValueError("WGOCTOPUS_BACKUP_INTERVAL_SECONDS must be a positive finite number") from None
    return directory, interval


def run_backup(url, directory):
    directory.mkdir(parents=True, exist_ok=True)
    # An interrupted mkdir or failed sync can leave existing but unsynced
    # entries. Repeat the whole parent chain, including on retries.
    directory = directory.resolve(strict=True)
    for parent in directory.parents:
        _fsync(parent)
    # Keep the lock file: unlinking it would create separate lock domains.
    fd = os.open(directory / ".scheduled-backup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        _recover(directory)
        copies = sorted((p for p in directory.iterdir() if _PATTERN.fullmatch(p.name)
                         and _timestamp(p.name) and stat.S_ISREG(p.lstat().st_mode)), reverse=True)
        now = datetime.now(UTC)
        if copies:
            now = max(now, _timestamp(copies[0].name) + timedelta(microseconds=1))
        stamp = now.strftime("%Y%m%dT%H%M%S%fZ")
        destination = directory / f"wgoctopus-{stamp}-{uuid.uuid4().hex}.db"
        pending = directory / f'.{destination.name}.pending'
        try:
            create_backup(url, pending)
        except Exception as exc:
            log.error("Scheduled SQLite backup snapshot failed (%s)", type(exc).__name__)
            raise
        ready = directory / f'.{destination.name}.ready'
        os.link(pending, ready)
        pending.unlink()
        try:
            _publish(ready, destination)
        except OSError as exc:
            log.error('Backup publication incomplete; retention skipped (%s)', type(exc).__name__)
            return False
        try:
            for old in copies[2:]:
                old.unlink()
            _fsync(directory)
        except OSError as exc:
            log.warning('Backup committed; cleanup incomplete (%s)', type(exc).__name__)
        return True

    finally:
        os.close(fd)


_POLL_SECONDS = 0.05
_SHUTDOWN_GRACE_SECONDS = 1.0
_TERMINATE_GRACE_SECONDS = 1.0
_KILL_GRACE_SECONDS = 1.0


def _worker(url, directory):
    try:
        if not run_backup(url, directory):
            raise SystemExit(2)
    except Exception as exc:  # noqa: BLE001 - do not expose exception text
        log.error("Scheduled SQLite backup failed (%s)", type(exc).__name__)
        raise SystemExit(1) from None


async def _wait_for_exit(process, timeout):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while process.is_alive() and loop.time() < deadline:
        await asyncio.sleep(min(_POLL_SECONDS, max(0, deadline - loop.time())))
    process.join(timeout=0)
    return not process.is_alive()


async def _stop_worker(process):
    if await _wait_for_exit(process, _SHUTDOWN_GRACE_SECONDS):
        return
    process.terminate()
    if await _wait_for_exit(process, _TERMINATE_GRACE_SECONDS):
        return
    process.kill()
    if not await _wait_for_exit(process, _KILL_GRACE_SECONDS):
        log.error("Scheduled SQLite backup worker did not exit after kill")


async def backup_loop(stop, url, directory, interval):
    # Spawn avoids inheriting live database connections and application threads.
    context = multiprocessing.get_context("spawn")
    while not stop.is_set():
        process = context.Process(target=_worker, args=(url, directory))
        try:
            process.start()
        except Exception as exc:  # noqa: BLE001 - do not expose secrets
            log.error("Scheduled SQLite backup worker failed to start (%s)", type(exc).__name__)
        else:
            try:
                while process.is_alive() and not stop.is_set():
                    try:
                        await asyncio.wait_for(stop.wait(), timeout=_POLL_SECONDS)
                    except TimeoutError:
                        pass
            finally:
                await _stop_worker(process)
            if process.exitcode == 0:
                log.info("Scheduled SQLite backup completed")
            elif process.exitcode is not None:
                log.error("Scheduled SQLite backup worker exited with code %s", process.exitcode)
            if not process.is_alive():
                process.close()
        if not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                pass
