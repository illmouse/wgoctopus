"""Live settings accessor: env > database > default, rebuilt when the database changes.

``LiveSettings`` is a drop-in for the frozen ``Settings`` dataclass: any field is readable as an
attribute (``settings.reconcile_interval``) and always reflects the current state, so consumers that
read at use time pick up database changes without a restart. Consumers that copied a value at
startup (constructor arguments, route definitions) keep the old value until restart; such keys are
marked ``restart_required`` in the registry.

Concurrency model: the resolved state (an immutable ``Settings`` plus the per-key ``Resolved`` map)
is swapped by reference, so reads take no lock and always see one consistent snapshot. Rebuilds
and writes are serialised by a lock. The app runs a single worker process (``workers=1``): changes
made by another process are not seen until the next reload.

``*_FILE`` secret files are re-read on every rebuild, so a rotated file is picked up on the next
change or explicit ``reload()``.
"""

import logging
import os
import threading
from collections.abc import Mapping
from typing import NamedTuple

from . import settings_store
from .config import Settings
from .settings_registry import REGISTRY, Described, Resolved, StoredValue, build_resolved, describe

log = logging.getLogger("wgoctopus.settings")


class _State(NamedTuple):
    settings: Settings
    resolved: dict[str, Resolved]
    rows: dict[str, StoredValue]


class LiveSettings:
    def __init__(self, env: Mapping[str, str] | None = None):
        self._env = os.environ if env is None else env
        self._lock = threading.RLock()
        self._sessions = None
        self._crypto = None
        self._callbacks = []
        self._state = self._build({})

    def _build(self, rows) -> _State:
        settings, resolved = build_resolved(self._env, rows)
        return _State(settings, resolved, dict(rows))

    # -- reads (lock-free) ---------------------------------------------------
    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self._state.settings, name)

    def snapshot(self) -> Settings:
        """The current immutable Settings; use it to read several values consistently."""
        return self._state.settings

    def get(self, key: str) -> Resolved:
        return self._state.resolved[key]

    def source(self, key: str) -> str:
        return self._state.resolved[key].source

    def stored_keys(self) -> frozenset[str]:
        """Keys that have a database row (used to flag values shadowed by the environment)."""
        return frozenset(self._state.rows)

    def describe(self) -> list[Described]:
        state = self._state
        return describe(self._env, state.rows)

    def view(self) -> dict[str, dict]:
        """Per-key value, source and lock state; secrets only report whether they are set."""
        state = self._state
        result = {}
        for key, item in state.resolved.items():
            spec = REGISTRY[key]
            entry = {"source": item.source, "locked": item.locked, "restart_required": spec.restart_required}
            if spec.secret:
                entry["set"] = item.value not in (None, "")
            else:
                entry["value"] = item.value
            result[key] = entry
        return result

    # -- change notification -------------------------------------------------
    def on_change(self, callback):
        """Register ``callback(changed_keys: frozenset[str])``, called after a snapshot swap that changed values.

        Callbacks run outside the lock, in the thread that made the change; an exception is logged and
        never propagates. Changed keys are found by diffing the old and new snapshots (the effective value
        and the source), so a no-op swap notifies nobody.
        """
        self._callbacks.append(callback)

    def _swap(self, state: _State) -> frozenset[str]:
        """Install ``state`` (caller holds the lock) and return the keys whose value or source changed."""
        old = self._state.resolved
        self._state = state
        return frozenset(key for key, item in state.resolved.items()
                         if key not in old or (old[key].effective, old[key].source) != (item.effective, item.source))

    def _notify(self, changed: frozenset[str]):
        if not changed:
            return
        for callback in list(self._callbacks):
            try:
                callback(changed)
            except Exception as exc:  # noqa: BLE001 - a hook must never break the write that triggered it
                log.error("Settings change hook failed (%s)", type(exc).__name__)

    # -- database ------------------------------------------------------------
    def attach_db(self, session_factory, crypto):
        """Start reading the settings table (call after migrations and after the crypto is bound)."""
        try:
            with session_factory() as session:
                rows = settings_store.load_all(session, crypto)
        except Exception as exc:  # noqa: BLE001 - an unreachable or unmigrated database must not stop startup
            log.error("Settings database unavailable, using environment and defaults (%s)", type(exc).__name__)
            return
        with self._lock:
            self._sessions, self._crypto = session_factory, crypto
            try:
                state = self._build(rows)
            except ValueError as exc:
                # A stored combination that no longer validates must not stop the service; keep env+default.
                log.error("Stored settings rejected, using environment and defaults (%s)", exc)
                state = self._build({})
            changed = self._swap(state)
        self._notify(changed)

    @property
    def attached(self) -> bool:
        return self._sessions is not None

    def reload(self, rows: Mapping[str, StoredValue] | None = None):
        """Rebuild the snapshot (re-reads ``*_FILE`` files). Without ``rows`` the database is re-read."""
        with self._lock:
            if rows is None:
                if self._sessions is None:
                    rows = self._state.rows
                else:
                    with self._sessions() as session:
                        rows = settings_store.load_all(session, self._crypto)
            changed = self._swap(self._build(rows))
        self._notify(changed)

    def write(self, key: str, value, actor: str, source: str = "db", also=None):
        """Validate and store a value, then swap the snapshot. Raises Locked, NotEditable or ValueError.

        ``also(session)`` runs in the same transaction (an audit event, a referential check); raising rolls back.
        """
        def action(session):
            result = settings_store.set_value(session, key, value, actor, source, crypto=self._crypto, env=self._env)
            if also is not None:
                also(session)
            return result
        self._mutate(action)

    def delete(self, key: str, actor: str, source: str = "db", also=None) -> bool:
        """Reset a key to its default. Returns False when nothing was stored (``also`` then does not run)."""
        def action(session):
            removed = settings_store.delete_value(session, key, actor, source, env=self._env)
            if removed and also is not None:
                also(session)
            return removed
        return self._mutate(action)

    def _mutate(self, action):
        if self._sessions is None:
            raise RuntimeError("settings database is not attached")
        with self._lock:
            with self._sessions.begin() as session:
                result = action(session)
                rows = settings_store.load_all(session, self._crypto)
                state = self._build(rows)  # a combination that does not validate rolls the write back
            changed = self._swap(state)
        self._notify(changed)
        return result
