"""Fernet encryption helpers for persisted secrets."""

import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


class Secret(str):
    """String secret with a non-disclosing representation."""

    def __repr__(self) -> str:
        return "Secret('[redacted]')"


_default: "Crypto | None" = None


def set_default_crypto(crypto: "Crypto | None") -> None:
    """Register the process-wide instance returned for ``Crypto()`` without a key."""
    global _default
    _default = crypto


class Crypto:
    """Encrypts stored secrets with the data key (DEK).

    ``Crypto(key)`` takes a ready DEK. ``Crypto()`` copies the registered default
    (set by the keystore at startup) or, failing that, reads the legacy
    WGOCTOPUS_MASTER_KEY(_FILE) environment variables as the key itself.
    """

    info: dict | None = None

    def __init__(self, key: str | bytes | None = None):
        if key is None and _default is not None:
            self._fernet = _default._fernet
            self.info = _default.info
            return
        if key is None:
            key = os.getenv("WGOCTOPUS_MASTER_KEY")
            key_file = os.getenv("WGOCTOPUS_MASTER_KEY_FILE")
            if key is None and key_file:
                try:
                    key = Path(key_file).read_bytes().strip()
                except OSError as exc:
                    raise RuntimeError("cannot read WGOCTOPUS_MASTER_KEY_FILE") from exc
        if not key:
            raise RuntimeError("set WGOCTOPUS_MASTER_KEY or WGOCTOPUS_MASTER_KEY_FILE")
        try:
            self._fernet = Fernet(key.encode() if isinstance(key, str) else key)
        except (ValueError, TypeError) as exc:
            raise RuntimeError("invalid WGOCTOPUS_MASTER_KEY: expected Fernet URL-safe key") from exc

    def encrypt(self, value: Secret | str) -> str:
        return self._fernet.encrypt(str(value).encode()).decode()

    def decrypt(self, value: str) -> Secret:
        try:
            return Secret(self._fernet.decrypt(value.encode()).decode())
        except (InvalidToken, ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError("secret decryption failed; check WGOCTOPUS_MASTER_KEY") from exc
