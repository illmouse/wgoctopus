"""API token resolver: the env token (locked, always valid) plus the stored token hash.

Only the SHA-256 hash of a minted token is stored (the token is a 256-bit random value, so a plain
fast hash is enough); the plaintext is returned once by ``mint_api_token`` and never kept.
``stored_hashes`` is the single lookup that roadmap 8a.4 (named tokens table) replaces.
"""

import hashlib
import hmac
import secrets

KEY = "api_token_hash"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def stored_hashes(live) -> list[str]:
    """Stored token hashes (hex). The one place 8a.4 swaps for a table of named tokens."""
    value = live.get(KEY).value
    return [value] if value else []


def has_tokens(live, env_token) -> bool:
    return bool(env_token) or bool(stored_hashes(live))


def verify_api_token(presented, env_token, live) -> bool:
    """True when ``presented`` matches the env token or a stored hash.

    Every candidate is compared (no early exit) with hmac.compare_digest.
    """
    if not presented:
        return False
    given = presented.encode()
    digest = hash_token(presented).encode()
    ok = False
    if env_token:
        ok |= hmac.compare_digest(given, env_token.encode())
    for stored in stored_hashes(live):
        ok |= hmac.compare_digest(digest, stored.encode())
    return ok


def mint_api_token(live, actor: str = "system") -> str:
    """Create a new token, store its hash (replacing any previous one) and return the plaintext once."""
    token = secrets.token_urlsafe(32)
    live.write(KEY, hash_token(token), actor)
    return token
