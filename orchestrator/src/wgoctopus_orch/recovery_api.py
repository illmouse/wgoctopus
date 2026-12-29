"""Isolated snapshot validation and restore API."""
import hmac
import itertools
import os
import secrets
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from . import ownership, restore_transaction
from .recovery_validation import SnapshotValidationError, validate_snapshot

WARNING = ('Stop all external SQLite clients and inhibit their automatic restarts. '
           'Only cooperative clients are fenced; arbitrary clients cannot be detected or stopped.')
ACK = 'external-clients-stopped'
RELEASE_ACK = 'accept-stale-snapshot-risk'
RELEASE_WARNING = ('The restored snapshot may omit nodes or differ from remote state. '
                   'Releasing quarantine permits automatic remote changes; the operator accepts this risk.')
MAX_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 256
MAX_AUTH_FAILURES = 10
AUTH_WINDOW_SECONDS = 60


def create_recovery_app(*, token: str, expires_at: float, backup_dir: Path,
                        master_key: bytes | None, expected_revision: str,
                        database: Path | None = None, restart=None, quarantined=False,
                        current_key=None, missing=False, scheduled_backup_dir: Path | None = None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    lock = threading.Lock()
    auth_lock = threading.Lock()
    revoked = threading.Event()
    enabled = database is not None and restart is not None and master_key is not None and not quarantined
    can_init = missing and database is not None and restart is not None and not quarantined
    auth_failures = []
    backup_dir = Path(backup_dir).absolute()
    scheduled_backup_dir = (Path(scheduled_backup_dir).absolute()
                            if scheduled_backup_dir is not None else None)

    @app.middleware('http')
    async def authorize(request, call_next):
        if request.method == 'GET' and request.url.path in (
            '/livez', '/readyz', '/recovery', '/recovery.js', '/recovery.css'
        ):
            response = await call_next(request)
            response.headers['Cache-Control'] = 'no-store'
            response.headers['Content-Security-Policy'] = (
                "default-src 'none'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
            )
            response.headers['X-Content-Type-Options'] = 'nosniff'
            response.headers['Referrer-Policy'] = 'no-referrer'
            return response
        supplied = request.headers.get('authorization', '')
        now = time.monotonic()
        with auth_lock:
            auth_failures[:] = [t for t in auth_failures if now - t < AUTH_WINDOW_SECONDS]
            valid = hmac.compare_digest(supplied.encode(), ('Bearer ' + token).encode())
            authorized = now < expires_at and valid and not revoked.is_set()
            limited = not valid and len(auth_failures) >= MAX_AUTH_FAILURES
            if not valid and not limited:
                auth_failures.append(now)
        if limited:
            return JSONResponse({'detail': 'rate limited'}, status_code=429,
                                headers={'Cache-Control': 'no-store',
                                         'Retry-After': str(AUTH_WINDOW_SECONDS)})
        if not authorized:
            return JSONResponse({'detail': 'unauthorized'}, status_code=401,
                                headers={'Cache-Control': 'no-store'})
        response = await call_next(request)
        response.headers['Cache-Control'] = 'no-store'
        # Schedule on the outer response, after middleware streams the final body.
        if getattr(request.state, 'installed', False):
            response.background = BackgroundTask(restart)
        return response

    assets = Path(__file__).parent / 'static'

    @app.get('/recovery', include_in_schema=False)
    def recovery_page():
        return FileResponse(assets / 'recovery.html', media_type='text/html')

    @app.get('/recovery.js', include_in_schema=False)
    def recovery_script():
        return FileResponse(assets / 'recovery.js', media_type='text/javascript')

    @app.get('/recovery.css', include_in_schema=False)
    def recovery_style():
        return FileResponse(assets / 'vendor/tabler/tabler.min.css', media_type='text/css')

    @app.get('/livez')
    def live():
        return {'status': 'ok'}

    @app.get('/readyz')
    def ready():
        return JSONResponse({'detail': 'not ready'}, status_code=503)

    @app.get('/status')
    def status():
        return {
            "recovery_backup_directory": str(backup_dir),
            "scheduled_backup_directory": str(scheduled_backup_dir) if scheduled_backup_dir is not None else None,
            'master_key_available': master_key is not None,
            'restore_available': enabled,
            'fresh_init_available': can_init,
            'quarantined': quarantined,
            'quarantine_release_warning': RELEASE_WARNING,
            'quarantine_release_header': f'X-Confirm-Quarantine-Release: {RELEASE_ACK}',
            'maintenance_warning': WARNING,
            'required_header': f'X-Restore-Maintenance: {ACK}',
        }

    @app.get('/backups')
    def backups():
        try:
            with os.scandir(backup_dir) as entries:
                found = list(itertools.islice(entries, MAX_ENTRIES + 1))
                result = [e.name for e in found[:MAX_ENTRIES]
                          if e.is_file(follow_symlinks=False) and not e.name.startswith('.')]
        except OSError:
            raise HTTPException(503, 'backup directory unavailable') from None
        return {'backups': sorted(result), 'truncated': len(found) > MAX_ENTRIES}

    def begin(request, install):
        if install:
            if not enabled:
                raise HTTPException(503, 'restore unavailable')
            if request.headers.getlist('x-restore-maintenance') != [ACK]:
                raise HTTPException(428, f'{WARNING} Confirm with X-Restore-Maintenance: {ACK}')
        if not lock.acquire(blocking=False):
            raise HTTPException(409, 'recovery operation in progress')

    @app.post('/quarantine/release')
    def release_quarantine(request: Request):
        if not quarantined or database is None or restart is None:
            raise HTTPException(409, 'quarantine release unavailable')
        if request.headers.getlist('x-confirm-quarantine-release') != [RELEASE_ACK]:
            raise HTTPException(428, RELEASE_WARNING)
        begin(request, False)
        try:
            if revoked.is_set() or time.monotonic() >= expires_at:
                raise HTTPException(401, 'unauthorized')
            try:
                restore_transaction.release_quarantine(database)
            except (ownership.OwnershipError, restore_transaction.RestoreError):
                raise HTTPException(409, 'unsafe quarantine state; inspect offline') from None
            except OSError:
                raise HTTPException(503, 'release durability uncertain; inspect offline') from None
            revoked.set()
            request.state.installed = True
            return {'quarantined': False, 'restarting': True}
        finally:
            lock.release()

    @app.post('/fresh-init')
    def fresh_init(request: Request):
        from .fresh_init import initialize

        if not can_init:
            raise HTTPException(409, 'fresh initialization unavailable')
        if (request.headers.getlist('x-restore-maintenance') != [ACK]
                or request.headers.getlist('x-confirm-fresh-init') != ['create-empty-database']):
            raise HTTPException(428, 'Confirm maintenance and creation of an empty database')
        begin(request, False)
        try:
            if revoked.is_set() or time.monotonic() >= expires_at:
                raise HTTPException(401, 'unauthorized')
            try:
                initialize(database, master_key, expected_revision)
            except (ownership.OwnershipError, restore_transaction.RestoreError):
                raise HTTPException(409, 'unsafe initialization state; inspect offline') from None
            except Exception:  # noqa: BLE001 - never expose SQL parameters or key material
                raise HTTPException(503, 'initialization failed; keep maintenance in effect') from None
            revoked.set()
            request.state.installed = True
            return {'initialized': True, 'restarting': True}
        finally:
            lock.release()

    def check(path, request, install):
        if revoked.is_set() or time.monotonic() >= expires_at:
            raise HTTPException(401, 'unauthorized')
        if master_key is None:
            raise HTTPException(503, 'master key unavailable; configure it and restart recovery')
        try:
            if install:
                if current_key is not None and current_key() != master_key:
                    raise HTTPException(503, 'master key changed; restart recovery')
                # The transaction validates and publishes the same read-only stage.
                restore_transaction.restore(database, path, master_key,
                                            expected_revision=expected_revision, maintenance=True,
                                            reject_quarantine=True)
                revoked.set()
                request.state.installed = True
                return {'installed': True, 'quarantined': True, 'restarting': True}
            validate_snapshot(path, master_key, expected_revision=expected_revision)
        except SnapshotValidationError:
            raise HTTPException(422, 'snapshot validation failed') from None
        except (ownership.OwnershipError, restore_transaction.RestoreError):
            raise HTTPException(409, 'maintenance conflict or unsafe restore state') from None
        except (OSError, RuntimeError):
            raise HTTPException(503, 'recovery failed; keep maintenance in effect') from None
        return {'valid': True, 'installed': False}

    @app.post('/validate/upload')
    async def validate_upload(request: Request):
        return await upload(request, False)

    @app.post('/restore/upload')
    async def restore_upload(request: Request):
        return await upload(request, True)

    async def upload(request, install):
        begin(request, install)
        try:
            with tempfile.TemporaryDirectory(prefix='wgoctopus-recovery-') as directory:
                path = Path(directory) / 'snapshot'
                size = 0
                with path.open('xb') as out:
                    async for chunk in request.stream():
                        size += len(chunk)
                        if size > MAX_BYTES:
                            raise HTTPException(413, 'snapshot too large')
                        out.write(chunk)
                return await run_in_threadpool(check, path, request, install)
        finally:
            lock.release()

    @app.post('/validate/local/{name}')
    def validate_local(name: str, request: Request):
        return local(name, request, False)

    @app.post('/restore/local/{name}')
    def restore_local(name: str, request: Request):
        return local(name, request, True)

    def local(name, request, install):
        if '\x00' in name or name.startswith('.') or '/' in name or '\\' in name:
            raise HTTPException(404, 'snapshot not found')
        begin(request, install)
        try:
            try:
                dirfd = os.open(backup_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    for suffix in ('-wal', '-shm', '-journal'):
                        try:
                            os.stat(name + suffix, dir_fd=dirfd, follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        raise HTTPException(422, 'snapshot has SQLite sidecars')
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
                finally:
                    os.close(dirfd)
                with os.fdopen(fd, 'rb') as source:
                    info = os.fstat(source.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                        raise HTTPException(422, 'invalid snapshot file')
                    with tempfile.TemporaryDirectory(prefix='wgoctopus-recovery-') as directory:
                        path = Path(directory) / 'snapshot'
                        with path.open('xb') as out:
                            remaining = MAX_BYTES + 1
                            while remaining:
                                chunk = source.read(min(1024 * 1024, remaining))
                                if not chunk:
                                    break
                                out.write(chunk)
                                remaining -= len(chunk)
                            if not remaining:
                                raise HTTPException(413, 'snapshot too large')
                        after = os.fstat(source.fileno())
                        if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                            after.st_size, after.st_mtime_ns, after.st_ctime_ns
                        ):
                            raise HTTPException(409, 'snapshot changed during copy')
                        return check(path, request, install)
            except OSError:
                raise HTTPException(404, 'snapshot unavailable') from None
        finally:
            lock.release()

    return app


def run(backup_dir: Path, master_key: bytes | None, revision: str, port: int, ttl: int, missing=False, host='127.0.0.1'):
    import uvicorn

    from .config import database_url
    from .db import migration_head
    from .keystore import data_dir_for, find_kek
    from .scheduled_backup import backup_directory

    url = database_url()
    database = ownership._database_path(url, allow_missing=True)
    quarantined = ownership.quarantined(database)

    def current_key():
        found = find_kek(data_dir_for(url))
        return found[0] if found else None

    def restart():
        restart_requested.set()
        server.should_exit = True

    restart_requested = threading.Event()
    token = secrets.token_urlsafe(32)
    app = create_recovery_app(token=token, expires_at=time.monotonic() + ttl,
                              backup_dir=backup_dir, master_key=master_key, expected_revision=revision,
                              database=database if revision == migration_head() else None,
                              quarantined=quarantined, restart=restart, current_key=current_key, missing=missing,
                              scheduled_backup_dir=backup_directory(url))
    server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, workers=1,
                                           access_log=False, timeout_graceful_shutdown=10))
    print(f'Recovery bearer token (expires in {ttl}s): {token}', flush=True)
    server.run()
    if restart_requested.is_set():
        args = [] if sys.argv[1:2] == ['recovery-api'] else sys.argv[1:]
        os.execv(sys.executable, [sys.executable, '-m', 'wgoctopus_orch', *args])
