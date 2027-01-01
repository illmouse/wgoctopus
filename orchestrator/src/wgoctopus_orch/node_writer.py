"""Serialize remote writers within the orchestrator's single DB owner."""

import asyncio
import threading
from contextlib import asynccontextmanager
from weakref import WeakValueDictionary

_locks = WeakValueDictionary()
_guard = threading.Lock()


@asynccontextmanager
async def node_writer(session_factory, node_id):
    # Sync API callers may use a different event loop from background tasks.
    bind = getattr(session_factory, 'kw', {}).get('bind', session_factory)
    with _guard:
        lock = _locks.setdefault((bind, node_id), threading.Lock())
    while not lock.acquire(blocking=False):
        await asyncio.sleep(0.001)
    try:
        yield
    finally:
        lock.release()
