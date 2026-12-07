"""Management SSH keys kept in the database, and the single resolver every SSH connection uses.

Private keys and passphrases are encrypted with the data key; only the public key and the fingerprint
are ever returned, logged or put in an event. Generated keys are ed25519. Imported keys are validated
by parsing them before anything is stored.

Resolution order for the key that authenticates the orchestrator to a node (``resolve_client_key``):

1. the node's own ``ssh_private_key_enc`` (per-node key, unchanged behaviour);
2. the node's ``ssh_key_id`` - a key stored in the database (Settings -> SSH keys); a dangling id raises SshKeyError;
3. the env ``WGOCTOPUS_SSH_KEY_FILE`` (when set it wins and locks the database default);
4. the database default key (setting ``ssh_default_key_id``).

``resolve_global_key`` is steps 3-4 only (the key used to bootstrap a node before it has its own key).
"""

import logging
from dataclasses import dataclass, field
from pathlib import Path

import asyncssh
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from .models import Node, SshKey
from .service import _event

log = logging.getLogger("wgoctopus.ssh_keys")

MAX_KEYS = 50
MAX_PRIVATE_KEY_BYTES = 16384
DEFAULT_SETTING = "ssh_default_key_id"
DEFAULT_FILE_KEY_NAME = "imported-from-file"


class SshKeyError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ResolvedKey:
    key: object = field(repr=False)  # asyncssh SSHKey (private); never log or serialise
    source: str  # node | env_file | db_default
    fingerprint: str


def _name(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 64:
        raise SshKeyError("invalid")
    return value.strip()


def _describe(key) -> tuple[str, str]:
    """(public key line, SHA256 fingerprint) of a parsed asyncssh key."""
    return key.export_public_key().decode().strip(), key.get_fingerprint()


def _read_secret_file(path) -> str | None:
    return Path(path).read_text().strip() if path else None


# -- resolution ---------------------------------------------------------------------------------

def env_file_key(settings) -> ResolvedKey | None:
    """The key in ``ssh_key_file`` (with ``ssh_key_passphrase_file``), parsed; None when no file is configured."""
    if not settings.ssh_key_file:
        return None
    key = asyncssh.import_private_key(Path(settings.ssh_key_file).read_bytes(),
                                      passphrase=_read_secret_file(settings.ssh_key_passphrase_file))
    return ResolvedKey(key, "env_file", key.get_fingerprint())


def load_db_key(row, crypto):
    passphrase = crypto.decrypt(row.passphrase) if row.passphrase else None
    return asyncssh.import_private_key(crypto.decrypt(row.private_key), passphrase=passphrase)


def db_default_key(settings, crypto, session_factory) -> ResolvedKey | None:
    key_id = getattr(settings, DEFAULT_SETTING, None)
    if key_id is None or session_factory is None or crypto is None:
        return None
    with session_factory() as session:
        row = session.get(SshKey, key_id)
        if row is None:
            log.warning("default SSH key id %s does not exist", key_id)
            return None
        key = load_db_key(row, crypto)
        return ResolvedKey(key, "db_default", row.fingerprint)


def resolve_global_key(settings, crypto=None, session_factory=None) -> ResolvedKey | None:
    """Env key file, else the database default key, else None."""
    return env_file_key(settings) or db_default_key(settings, crypto, session_factory)


def resolve_client_key(node, settings, crypto=None, session_factory=None) -> ResolvedKey | None:
    """The key a connection to ``node`` authenticates with (see the module docstring for the order)."""
    node_key = getattr(node, "ssh_private_key_enc", None)
    if node_key:
        if crypto is None:
            from .crypto import Crypto
            crypto = Crypto()
        key = asyncssh.import_private_key(crypto.decrypt(node_key))
        return ResolvedKey(key, "node", key.get_fingerprint())
    key_id = getattr(node, "ssh_key_id", None)
    if key_id is not None:
        if session_factory is None:
            raise SshKeyError("missing")
        if crypto is None:
            from .crypto import Crypto
            crypto = Crypto()
        with session_factory() as session:
            row = session.get(SshKey, key_id)
            if row is None:
                raise SshKeyError("missing")
            return ResolvedKey(load_db_key(row, crypto), "node_key_id", row.fingerprint)
    return resolve_global_key(settings, crypto, session_factory)


# -- state --------------------------------------------------------------------------------------

def env_file_available(settings) -> bool:
    return bool(settings.ssh_key_file) and Path(settings.ssh_key_file).is_file()


def default_locked(settings) -> bool:
    """True when the env key file supplies the global key, so the database default cannot be chosen."""
    return bool(settings.ssh_key_file)


def key_json(row, default_id=None) -> dict:
    return {"id": row.id, "name": row.name, "public_key": row.public_key, "fingerprint": row.fingerprint,
            "source": row.source, "is_default": row.id == default_id, "created_at": row.created_at,
            "created_by": row.created_by}


def list_keys(session, default_id=None) -> list[dict]:
    return [key_json(r, default_id) for r in session.scalars(select(SshKey).order_by(SshKey.id))]


# -- create / delete ----------------------------------------------------------------------------

def _store(session, name, key, private_text, passphrase, source, actor, crypto) -> SshKey:
    name = _name(name)
    if session.scalar(select(func.count()).select_from(SshKey)) >= MAX_KEYS:
        raise SshKeyError("too_many_keys")
    if session.scalar(select(SshKey.id).where(SshKey.name == name)) is not None:
        raise SshKeyError("conflict")
    public, fingerprint = _describe(key)
    row = SshKey(name=name, public_key=public, private_key=crypto.encrypt(private_text),
                 passphrase=crypto.encrypt(passphrase) if passphrase else None, fingerprint=fingerprint,
                 source=source, created_by=str(actor))
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        raise SshKeyError("conflict") from None
    _event(session, "ssh_key.created", row.name, {"id": row.id, "name": row.name, "source": source, "by": str(actor)})
    return row


def generate_key(session, name, actor, crypto) -> SshKey:
    name = _name(name)
    key = asyncssh.generate_private_key("ssh-ed25519", comment=f"wgoctopus:{name}")
    return _store(session, name, key, key.export_private_key().decode(), None, "generated", actor, crypto)


def parse_private_key(private_text, passphrase=None):
    """Parse an OpenSSH/PEM private key; raises SshKeyError("invalid_key") without echoing any input."""
    if (not isinstance(private_text, str) or not private_text.strip()
            or len(private_text.encode()) > MAX_PRIVATE_KEY_BYTES
            or (passphrase is not None and not isinstance(passphrase, str))):
        raise SshKeyError("invalid_key")
    try:
        return asyncssh.import_private_key(private_text, passphrase=passphrase or None)
    except Exception:  # noqa: BLE001 - asyncssh raises several types; none may leak key material
        raise SshKeyError("invalid_key") from None


def import_key(session, name, private_text, passphrase, actor, crypto) -> SshKey:
    name = _name(name)
    key = parse_private_key(private_text, passphrase)
    return _store(session, name, key, private_text, passphrase or None, "imported", actor, crypto)


def import_env_file(session, name, settings, actor, crypto) -> SshKey:
    """Read ``ssh_key_file`` into the database as an imported key. Only ever called on an explicit request."""
    if not env_file_available(settings):
        raise SshKeyError("no_key_file")
    try:
        private_text = Path(settings.ssh_key_file).read_text()
        passphrase = _read_secret_file(settings.ssh_key_passphrase_file)
    except (OSError, UnicodeDecodeError):
        raise SshKeyError("no_key_file") from None
    return import_key(session, name or DEFAULT_FILE_KEY_NAME, private_text, passphrase, actor, crypto)


def delete_key(session, key_id, actor, default_id=None) -> None:
    row = session.get(SshKey, key_id)
    if row is None:
        raise SshKeyError("not_found")
    if default_id is not None and row.id == default_id:
        raise SshKeyError("is_default")
    if session.scalar(select(Node.id).where(Node.ssh_key_id == row.id).limit(1)) is not None:
        raise SshKeyError("in_use")
    name = row.name
    session.delete(row)
    session.flush()
    _event(session, "ssh_key.deleted", name, {"id": key_id, "name": name, "by": str(actor)})


def set_default(live, key_id, actor) -> None:
    """Choose (or with ``None`` clear) the database default key through the live settings."""
    if default_locked(live.snapshot()):
        raise SshKeyError("locked")
    previous = live.snapshot().ssh_default_key_id

    def record(session):
        if key_id is not None and session.get(SshKey, key_id) is None:
            raise SshKeyError("not_found")
        _event(session, "ssh_key.default_changed", str(key_id) if key_id is not None else "-",
               {"id": key_id, "previous_id": previous, "by": str(actor)})

    from .settings_store import Locked
    try:
        if key_id is None:
            live.delete(DEFAULT_SETTING, str(actor), also=record)
        else:
            live.write(DEFAULT_SETTING, key_id, str(actor), also=record)
    except Locked:
        raise SshKeyError("locked") from None
