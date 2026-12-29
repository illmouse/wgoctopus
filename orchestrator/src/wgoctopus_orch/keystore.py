"""Envelope encryption key store.

A random data key (DEK, a Fernet key) encrypts all stored secrets. The master
key is a key-encryption key (KEK) that only wraps the DEK. The wrapped DEK, a
format version and a canary live in the ``crypto_keys`` table.
"""

import hashlib
import logging
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import inspect, select, text
from sqlalchemy.engine import make_url

from .crypto import Crypto, set_default_crypto
from .models import CryptoKey

log = logging.getLogger(__name__)

WRAP_VERSION = 1
CANARY_PLAIN = "wgoctopus-canary-v1"
KEY_FILE_NAME = "master.key"
NEW_SUFFIX = ".new"
LOCATIONS_WARNING = "master key is stored next to the database; supply it from a separate mount for production"

# Every column holding data encrypted with the DEK.
ENCRYPTED_COLUMNS = (
    ("instances", "private_key_enc"),
    ("nodes", "agent_token_enc"),
    ("nodes", "ssh_private_key_enc"),
    ("nodes", "ssh_password_enc"),
    ("ssh_keys", "private_key"),
    ("ssh_keys", "passphrase"),
    ("peers", "private_key_enc"),
    ("peers", "preshared_key_enc"),
    ("node_revision_history", "encrypted_state"),
    ("provision_candidates", "private_key_enc"),
    ("provision_cleanup_intents", "recovery_payload_enc"),
)

# Secrets re-encrypted by rotate_data_key but that must still be rotated at their source.
MANUAL_DB_COLUMNS = (
    ("instances.private_key_enc", "instances", "private_key_enc"),
    ("nodes.agent_token_enc", "nodes", "agent_token_enc"),
    ("nodes.ssh_password_enc", "nodes", "ssh_password_enc"),
    ("ssh_keys.private_key", "ssh_keys", "private_key"),
    ("ssh_keys.passphrase", "ssh_keys", "passphrase"),
    ("peers.private_key_enc", "peers", "private_key_enc"),
    ("peers.preshared_key_enc", "peers", "preshared_key_enc"),
    ("node_revision_history.encrypted_state", "node_revision_history", "encrypted_state"),
    ("provision_candidates.private_key_enc", "provision_candidates", "private_key_enc"),
    ("provision_cleanup_intents.recovery_payload_enc", "provision_cleanup_intents", "recovery_payload_enc"),
)

# Extra guidance for stored historical or pending material.
MANUAL_DB_NOTES = {
    "node_revision_history.encrypted_state": "advisory: historical secrets; truncate after a real compromise",
    "provision_candidates.private_key_enc": "advisory: pending management keys require investigation after compromise",
    "provision_cleanup_intents.recovery_payload_enc": "advisory: recovery images may contain authorized keys",
}


def fingerprint(kek: bytes) -> str:
    return hashlib.sha256(kek).hexdigest()[:16]


def data_dir_for(url: str | None) -> Path | None:
    """WGOCTOPUS_DATA_DIR, else the directory of the SQLite file, else None."""
    configured = os.getenv("WGOCTOPUS_DATA_DIR")
    if configured:
        return Path(configured)
    if url:
        parsed = make_url(url)
        if parsed.get_backend_name() == "sqlite" and parsed.database not in (None, "", ":memory:"):
            return Path(os.path.abspath(parsed.database)).resolve().parent
    return None


def _validate(key: bytes, label: str) -> bytes:
    try:
        Fernet(key)
    except (ValueError, TypeError) as exc:
        raise RuntimeError(f"invalid {label}: expected Fernet URL-safe key") from exc
    return key


def read_key_file(path: Path) -> bytes:
    """Read a key file; refuse when it is world-readable, warn when group-accessible."""
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        data = path.read_bytes().strip()
    except OSError as exc:
        raise RuntimeError(f"cannot read key file {path}") from exc
    if mode & 0o007:
        raise RuntimeError(f"key file {path} is world-readable (mode {mode:04o}); run: chmod 600 {path}")
    if mode & 0o020:
        log.warning("key file is writable by its group (mode %04o); 0600 is recommended", mode)
    elif mode & 0o040:
        log.info("key file is readable by its group (mode %04o); expected for mounted secrets "
                 "(e.g. Kubernetes fsGroup), 0600 otherwise", mode)
    return _validate(data, f"key file {path}")


def write_key_file(path: Path, key: bytes) -> None:
    """Create a new key file, mode 0600, never overwriting."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(key + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def env_kek() -> tuple[bytes, str] | None:
    """KEK from WGOCTOPUS_MASTER_KEY / WGOCTOPUS_MASTER_KEY_FILE, if configured."""
    value = os.getenv("WGOCTOPUS_MASTER_KEY")
    if value:
        return _validate(value.strip().encode(), "WGOCTOPUS_MASTER_KEY"), "env"
    key_file = os.getenv("WGOCTOPUS_MASTER_KEY_FILE")
    if key_file:
        return read_key_file(Path(key_file)), "env_file"
    return None


def find_kek(data_dir: Path | None) -> tuple[bytes, str] | None:
    """Existing KEK from providers, in order: env, key file in the data dir. Never generates."""
    found = env_kek()
    if found:
        return found
    if data_dir is not None and (data_dir / KEY_FILE_NAME).exists():
        return read_key_file(data_dir / KEY_FILE_NAME), "data_dir_file"
    return None


def _wrap(kek: bytes, dek: bytes) -> str:
    return Fernet(kek).encrypt(dek).decode()


class KeyUnwrapError(RuntimeError):
    """The wrapped key or canary could not be verified."""


def _unwrap(row: CryptoKey, kek: bytes) -> bytes:
    if row.version != WRAP_VERSION:
        raise RuntimeError(f"unsupported wrapped key format version {row.version}")
    try:
        dek = Fernet(kek).decrypt(row.wrapped_dek.encode())
        canary = getattr(row, "canary", None)
        if not canary or Fernet(dek).decrypt(canary.encode()).decode() != CANARY_PLAIN:
            raise InvalidToken
    except (InvalidToken, ValueError, TypeError, AttributeError, UnicodeError):
        raise KeyUnwrapError(_MISMATCH) from None
    return dek


_MISMATCH = ("master key does not match the database (wrapped data key or canary cannot be verified); "
             "supply the original key via WGOCTOPUS_MASTER_KEY / WGOCTOPUS_MASTER_KEY_FILE or restore "
             "master.key from backup; a new key is never auto-generated over existing data")


def _encrypted_columns(session):
    tables = set(inspect(session.connection()).get_table_names())
    optional = {'provision_candidates', 'provision_cleanup_intents'}
    return ((table, column) for table, column in ENCRYPTED_COLUMNS
            if table not in optional or table in tables)


def _db_has_encrypted_data(session) -> bool:
    for table, column in _encrypted_columns(session):
        if session.execute(text(f"SELECT 1 FROM {table} WHERE {column} IS NOT NULL AND {column} != '' LIMIT 1")).first():
            return True
    return False


def _sample_encrypted(session) -> str | None:
    for table, column in _encrypted_columns(session):
        row = session.execute(text(f"SELECT {column} FROM {table} WHERE {column} IS NOT NULL AND {column} != '' LIMIT 1")).first()
        if row:
            return row[0]
    return None


def _active_row(session) -> CryptoKey | None:
    return session.scalars(select(CryptoKey).where(CryptoKey.is_active.is_(True)).order_by(CryptoKey.id.desc())).first()


def _new_row(dek: bytes, kek: bytes) -> CryptoKey:
    return CryptoKey(version=WRAP_VERSION, wrapped_dek=_wrap(kek, dek),
                     canary=Fernet(dek).encrypt(CANARY_PLAIN.encode()).decode(),
                     kek_fingerprint=fingerprint(kek), is_active=True, created_at=datetime.now(UTC))


def _need_data_dir(data_dir: Path | None) -> Path:
    if data_dir is None:
        raise RuntimeError("no master key configured and no data directory to generate one in; set "
                           "WGOCTOPUS_MASTER_KEY(_FILE) or WGOCTOPUS_DATA_DIR")
    return data_dir


def _unwrap_with_recovery(row: CryptoKey, kek: bytes, source: str, data_dir: Path | None) -> tuple[bytes, bytes]:
    """Unwrap; if the data-dir key is stale and an interrupted rotation left master.key.new, promote it."""
    try:
        return _unwrap(row, kek), kek
    except RuntimeError:
        if source != "data_dir_file" or data_dir is None:
            raise
        pending = data_dir / (KEY_FILE_NAME + NEW_SUFFIX)
        if not pending.exists():
            raise
        new_kek = read_key_file(pending)
        dek = _unwrap(row, new_kek)
        os.replace(pending, data_dir / KEY_FILE_NAME)
        log.warning("recovered interrupted master key rotation; %s promoted", KEY_FILE_NAME)
        return dek, new_kek


def _finish(dek: bytes, kek: bytes, source: str) -> Crypto:
    crypto = Crypto(dek)
    crypto.info = {"source": source, "fingerprint": fingerprint(kek)}
    set_default_crypto(crypto)
    if source in ("data_dir_file", "generated_file"):
        log.warning(LOCATIONS_WARNING)
    return crypto


def verify_crypto(session_factory, data_dir: Path | None = None, *, crypto: Crypto | None = None) -> None:
    """Verify existing key material without mutating the database or key files."""
    with session_factory() as session:
        row = _active_row(session)
        if crypto is not None:
            sample = getattr(row, "canary", None) if row is not None else _sample_encrypted(session)
            canary = row is not None
            if canary and not sample:
                raise RuntimeError("wrapped data key has no canary")
            if sample is None:
                found = find_kek(data_dir)
                if found is not None:
                    if found[1] == "data_dir_file":
                        raise RuntimeError("cannot verify injected key against a data directory key")
                    sample = Fernet(found[0]).encrypt(CANARY_PLAIN.encode()).decode()
                    canary = True
            if sample is not None:
                try:
                    plaintext = crypto.decrypt(sample)
                    if canary and plaintext != CANARY_PLAIN:
                        raise RuntimeError("data key canary mismatch")
                except (RuntimeError, AttributeError, TypeError):
                    raise RuntimeError("data key cannot decrypt existing secrets") from None
            return
        if row is not None:
            found = find_kek(data_dir)
            if found is None:
                raise RuntimeError("wrapped data key requires the original master key")
            kek, source = found
            try:
                _unwrap(row, kek)
            except RuntimeError:
                pending = data_dir / (KEY_FILE_NAME + NEW_SUFFIX) if data_dir else None
                if source != "data_dir_file" or pending is None or not pending.exists():
                    raise
                _unwrap(row, read_key_file(pending))
        elif _db_has_encrypted_data(session):
            found = env_kek()
            if found is None:
                raise RuntimeError("legacy encrypted data requires the original master key")
            sample = _sample_encrypted(session)
            try:
                Fernet(found[0]).decrypt(sample.encode())
            except (InvalidToken, ValueError, TypeError, AttributeError):
                raise RuntimeError("the legacy master key cannot decrypt existing secrets") from None
        else:
            find_kek(data_dir)


def load_crypto(session_factory, data_dir: Path | None = None) -> Crypto:
    """Resolve the DEK at startup (migrations must already have run) and register it as default."""
    with session_factory() as session:
        row = _active_row(session)
        if row is not None:
            found = find_kek(data_dir)
            if found is None:
                raise RuntimeError("the database holds a wrapped data key but no master key is available; set "
                                   "WGOCTOPUS_MASTER_KEY(_FILE) or restore master.key in the data directory; "
                                   "a new key is never auto-generated")
            kek, source = found
            dek, kek = _unwrap_with_recovery(row, kek, source, data_dir)
            return _finish(dek, kek, source)

        if _db_has_encrypted_data(session):
            found = env_kek()
            if found is None:
                raise RuntimeError("the database holds encrypted data from before envelope encryption; the legacy "
                                   "key is required once: set WGOCTOPUS_MASTER_KEY or WGOCTOPUS_MASTER_KEY_FILE "
                                   "to the key used so far (it is kept as the data key; no secret is re-encrypted)")
            legacy, source = found
            sample = _sample_encrypted(session)
            if sample is not None:
                try:
                    Fernet(legacy).decrypt(sample.encode())
                except (InvalidToken, ValueError):
                    raise RuntimeError("the legacy master key cannot decrypt existing secrets; "
                                       "refusing to continue; supply the original key") from None
            # KEK == DEK until `rotate-master-key` is run.
            session.add(_new_row(legacy, legacy))
            session.commit()
            log.warning("legacy master key adopted as data key; run rotate-master-key to separate the KEK")
            return _finish(legacy, legacy, source)

        found = find_kek(data_dir)
        if found is None:
            kek = Fernet.generate_key()
            write_key_file(_need_data_dir(data_dir) / KEY_FILE_NAME, kek)
            source = "generated_file"
        else:
            kek, source = found
        dek = Fernet.generate_key()
        session.add(_new_row(dek, kek))
        session.commit()
        return _finish(dek, kek, source)


# --- CLI operations -------------------------------------------------------------------

def rotate_master_key(session_factory, data_dir: Path | None, *, new_key_file: Path | None = None,
                      generate: bool = False) -> dict:
    """Re-wrap the DEK with a new KEK in one transaction. DEK and canary stay unchanged."""
    if bool(new_key_file) == bool(generate):
        raise RuntimeError("pass exactly one of --new-key-file or --generate")
    found = find_kek(data_dir)
    if found is None:
        raise RuntimeError("current master key not available (WGOCTOPUS_MASTER_KEY(_FILE) or master.key)")
    old_kek, source = found
    key_path = data_dir / KEY_FILE_NAME if data_dir is not None else None
    new_kek = Fernet.generate_key() if generate else read_key_file(new_key_file)
    install = source == "data_dir_file" or generate
    if install:
        key_path = _need_data_dir(data_dir) / KEY_FILE_NAME
        if key_path.exists() and source != "data_dir_file":
            raise RuntimeError(f"{key_path} already exists and is not the current key; move it away first")
    with session_factory() as session:
        row = _active_row(session)
        if row is None:
            raise RuntimeError("no wrapped data key in the database; start the orchestrator once first")
        dek = _unwrap(row, old_kek)
        pending = None
        if install:
            pending = key_path.with_name(KEY_FILE_NAME + NEW_SUFFIX)
            pending.unlink(missing_ok=True)
            write_key_file(pending, new_kek)
        try:
            row.wrapped_dek = _wrap(new_kek, dek)
            row.kek_fingerprint = fingerprint(new_kek)
            session.commit()
        except BaseException:
            if pending is not None:
                pending.unlink(missing_ok=True)
            raise
    if pending is not None:
        os.replace(pending, key_path)
    return {"fingerprint": fingerprint(new_kek), "previous_source": source, "installed": install}


def rotate_data_key(session_factory, data_dir: Path | None) -> dict:
    """Re-encrypt every stored secret with a fresh DEK in one transaction.

    Unlike :func:`rotate_master_key` (which only re-wraps the existing DEK), this changes the
    data key itself: each encrypted column is decrypted with the old DEK, encrypted with the
    new one, and the new active ``crypto_keys`` row is added in the same transaction, so a
    failure leaves the database untouched.
    """
    found = find_kek(data_dir)
    if found is None:
        raise RuntimeError("current master key not available (WGOCTOPUS_MASTER_KEY(_FILE) or master.key)")
    kek, _source = found
    new_dek = Fernet.generate_key()
    reencrypted: dict[str, int] = {}
    with session_factory() as session:
        old = _active_row(session)
        if old is None:
            raise RuntimeError("no wrapped data key in the database; start the orchestrator once first")
        old_dek = _unwrap(old, kek)
        old_crypto = Crypto(old_dek)
        new_crypto = Crypto(new_dek)
        try:
            for table, column in _encrypted_columns(session):
                primary_key = "node_id" if table in {"provision_candidates", "provision_cleanup_intents"} else "id"
                rows = session.execute(text(
                    f"SELECT {primary_key}, {column} FROM {table} "
                    f"WHERE {column} IS NOT NULL AND {column} != ''"
                )).all()
                for row_id, value in rows:
                    session.execute(
                        text(f"UPDATE {table} SET {column} = :value WHERE {primary_key} = :id"),
                        {"value": new_crypto.encrypt(old_crypto.decrypt(value)), "id": row_id},
                    )
                if rows:
                    reencrypted[table] = reencrypted.get(table, 0) + len(rows)
            session.add(_new_row(new_dek, kek))
            old.is_active = False
            session.commit()
        except BaseException:
            session.rollback()
            raise
    return {"old_fingerprint": fingerprint(old_dek), "new_fingerprint": fingerprint(new_dek),
            "reencrypted": reencrypted}


def _count_where(session, table: str, column: str) -> int:
    return session.execute(text(
        f"SELECT count(*) FROM {table} WHERE {column} IS NOT NULL AND {column} != ''"
    )).scalar_one()


def rotation_report(session_factory) -> dict:
    """What still needs MANUAL rotation after ``rotate-keys`` (counts and names only)."""
    from .settings_registry import SECRET_KEYS

    with session_factory() as session:
        node_keys = _count_where(session, "nodes", "ssh_private_key_enc")
        manual_db = {}
        available = set(_encrypted_columns(session))
        for label, table, column in MANUAL_DB_COLUMNS:
            if (table, column) not in available:
                continue
            count = _count_where(session, table, column)
            if count:
                manual_db[label] = count
    manual_external = sorted(
        (SECRET_KEYS - {"master_key", "database_url"})
        | {"ssh_key_file", "ssh_key_passphrase_file"}
    )
    return {
        "auto_rotated": {"node_ssh_keys": node_keys},
        "manual_db": manual_db,
        "manual_db_notes": {label: note for label, note in MANUAL_DB_NOTES.items() if label in manual_db},
        "manual_external": manual_external,
    }


def export_key(data_dir: Path | None) -> bytes:
    found = find_kek(data_dir)
    if found is None:
        raise RuntimeError("no master key available to export")
    return found[0]


def crypto_for_url(url: str) -> Crypto:
    """Load the Crypto for a migrated database URL (CLI helpers, importer, dev seed)."""
    from .db import cli_engine, make_session_factory

    with cli_engine(url, migrate=False) as engine:
        return load_crypto(make_session_factory(engine), data_dir_for(url))


class DeferredCrypto:
    """Stands in for Crypto while the app builds; bound to the real one after migrations."""

    info: dict | None = None

    def __init__(self):
        self._target: Crypto | None = None

    def bind(self, crypto: Crypto) -> None:
        self._target, self.info = crypto, crypto.info

    def _bound(self) -> Crypto:
        if self._target is None:
            raise RuntimeError("master key not loaded yet (application is still starting)")
        return self._target

    def encrypt(self, value):
        return self._bound().encrypt(value)

    def decrypt(self, value):
        return self._bound().decrypt(value)
