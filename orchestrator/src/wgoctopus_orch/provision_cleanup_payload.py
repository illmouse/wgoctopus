"""Identity-bound recovery serialization, independent of approval freshness checks."""

import base64
import binascii
import json
from dataclasses import asdict, dataclass, field
from hashlib import sha256

from . import node_identity
from .provision_bootstrap_cleanup import CleanupRefused
from .ssh_identity import ApprovedIdentitySnapshot


@dataclass(frozen=True)
class RecoveryPayload:
    node_id: int
    intent_id: str
    context: dict = field(repr=False)
    keys: tuple[str, str] = field(repr=False)
    preimage: bytes = field(repr=False)
    postimage: bytes = field(repr=False)
    pre: str
    post: str
    intent_digest: str
    approval: ApprovedIdentitySnapshot = field(repr=False)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _validate(data):
    if (not isinstance(data, dict) or set(data) != {
            'version', 'node_id', 'intent_id', 'context', 'keys', 'preimage',
            'postimage', 'pre', 'post', 'intent_digest', 'approval'}
            or type(data['version']) is not int or data['version'] != 2
            or type(data['node_id']) is not int or data['node_id'] <= 0
            or not isinstance(data['intent_id'], str) or not data['intent_id']
            or not isinstance(data['context'], dict)
            or not isinstance(data['keys'], list) or len(data['keys']) != 2):
        raise ValueError
    approval = data['approval']
    if (not isinstance(approval, dict) or set(approval) != {
            'node_id', 'raw_host', 'canonical_host', 'port', 'public_key', 'revision'}
            or type(approval['node_id']) is not int or approval['node_id'] != data['node_id']
            or not isinstance(approval['raw_host'], str)
            or not isinstance(approval['canonical_host'], str)
            or node_identity.canonical_host(approval['raw_host']) != approval['canonical_host']
            or type(approval['port']) is not int or not 1 <= approval['port'] <= 65535
            or type(approval['revision']) is not int or approval['revision'] < 0
            or not isinstance(approval['public_key'], str)
            or node_identity.public_key(approval['public_key']) != approval['public_key']):
        raise ValueError
    images = []
    for name in ('preimage', 'postimage'):
        encoded = data[name]
        if not isinstance(encoded, str):
            raise TypeError
        image = base64.b64decode(encoded, validate=True)
        if len(image) > 48000 or base64.b64encode(image).decode('ascii') != encoded:
            raise ValueError
        images.append(image)
    for digest in [*data['keys'], data['pre'], data['post'], data['intent_digest']]:
        if (not isinstance(digest, str) or len(digest) != 64
                or any(c not in '0123456789abcdef' for c in digest)):
            raise ValueError
    if (data['pre'] != sha256(images[0]).hexdigest()
            or data['post'] != sha256(images[1]).hexdigest()):
        raise ValueError
    identity = {name: data[name] for name in ('intent_id', 'context', 'keys', 'pre', 'post')}
    if data['intent_digest'] != sha256(_canonical(identity).encode()).hexdigest():
        raise ValueError
    return RecoveryPayload(
        node_id=data['node_id'], intent_id=data['intent_id'], context=data['context'],
        keys=tuple(data['keys']), preimage=images[0], postimage=images[1],
        pre=data['pre'], post=data['post'], intent_digest=data['intent_digest'],
        approval=ApprovedIdentitySnapshot(**approval))


def encode_recovery_payload(crypto, payload: RecoveryPayload) -> str:
    """Encrypt a structurally valid snapshot; this does not establish current approval."""
    try:
        if not isinstance(payload, RecoveryPayload) or not isinstance(
                payload.approval, ApprovedIdentitySnapshot):
            raise TypeError
        data = {**asdict(payload), 'version': 2, 'keys': list(payload.keys),
                'preimage': base64.b64encode(payload.preimage).decode('ascii'),
                'postimage': base64.b64encode(payload.postimage).decode('ascii')}
        _validate(data)
        text = _canonical(data)
        if len(text) > 160000:
            raise ValueError
        return crypto.encrypt(text)
    except (ValueError, TypeError, KeyError, binascii.Error, UnicodeError, RecursionError):
        raise CleanupRefused('invalid cleanup recovery payload; manual recovery required') from None


def decode_recovery_payload(crypto, encrypted: str) -> RecoveryPayload:
    """Decode only bound v2 data; callers must separately recheck current approval."""
    try:
        if not isinstance(encrypted, str) or len(encrypted) > 220000:
            raise ValueError
        text = crypto.decrypt(encrypted)
        if not isinstance(text, str) or len(text) > 160000:
            raise ValueError
        data = json.loads(text)
        if _canonical(data) != text:
            raise ValueError
        return _validate(data)
    except (ValueError, RuntimeError, TypeError, KeyError, binascii.Error, UnicodeError,
            RecursionError):
        raise CleanupRefused('invalid cleanup recovery payload; manual recovery required') from None
