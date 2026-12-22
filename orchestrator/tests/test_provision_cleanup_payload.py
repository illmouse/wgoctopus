import json
from dataclasses import replace
from hashlib import sha256

import asyncssh
import pytest

from wgoctopus_orch.provision_bootstrap_cleanup import CleanupRefused
from wgoctopus_orch.provision_cleanup_payload import (
    RecoveryPayload,
    decode_recovery_payload,
    encode_recovery_payload,
)
from wgoctopus_orch.ssh_identity import ApprovedIdentitySnapshot


@pytest.fixture
def payload():
    key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip()
    approval = ApprovedIdentitySnapshot(1, '2001:0db8::1', '2001:db8::1', 22, key, 3)
    preimage, postimage = b'secret\x00pre', b'secret\xffpost'
    pre, post = (sha256(image).hexdigest() for image in (preimage, postimage))
    keys = ('a' * 64, 'b' * 64)
    context = {'account': {'uid': 0}, 'policy': ['example'], 'management_user': 'manager'}
    identity = {'intent_id': 'intent', 'context': context, 'keys': list(keys), 'pre': pre, 'post': post}
    digest = sha256(json.dumps(identity, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return RecoveryPayload(1, 'intent', context, keys, preimage, postimage, pre, post,
                           digest, approval)


def test_roundtrip(crypto, payload):
    encoded = encode_recovery_payload(crypto, payload)
    assert decode_recovery_payload(crypto, encoded) == payload
    assert 'secret' not in repr(decode_recovery_payload(crypto, encoded))
    assert 'secret' not in encoded


@pytest.mark.parametrize('change', [
    {'version': 1}, {'version': 3}, {'version': True}, {'approval': None},
])
def test_unbound_and_unknown_versions_rejected(crypto, payload, change):
    data = json.loads(crypto.decrypt(encode_recovery_payload(crypto, payload)))
    data.update(change)
    with pytest.raises(CleanupRefused, match='manual recovery'):
        decode_recovery_payload(crypto, crypto.encrypt(json.dumps(data, sort_keys=True, separators=(',', ':'))))


@pytest.mark.parametrize('field,value', [
    ('node_id', True), ('node_id', 2), ('raw_host', 'example.com'),
    ('canonical_host', '2001:0db8::1'), ('port', True), ('port', 0), ('port', 65536),
    ('revision', True), ('revision', -1), ('public_key', 'bad key'),
])
def test_bad_approval_rejected(crypto, payload, field, value):
    invalid = replace(payload, approval=replace(payload.approval, **{field: value}))
    with pytest.raises(CleanupRefused, match='manual recovery'):
        encode_recovery_payload(crypto, invalid)
    data = json.loads(crypto.decrypt(encode_recovery_payload(crypto, payload)))
    data['approval'][field] = value
    with pytest.raises(CleanupRefused, match='manual recovery'):
        decode_recovery_payload(crypto, crypto.encrypt(json.dumps(data, sort_keys=True, separators=(',', ':'))))


def test_missing_approval_and_fields_rejected(crypto, payload):
    data = json.loads(crypto.decrypt(encode_recovery_payload(crypto, payload)))
    for item in ('approval', 'preimage', 'intent_digest'):
        changed = dict(data)
        del changed[item]
        with pytest.raises(CleanupRefused, match='manual recovery'):
            decode_recovery_payload(crypto, crypto.encrypt(json.dumps(changed, sort_keys=True, separators=(',', ':'))))
    del data['approval']['revision']
    with pytest.raises(CleanupRefused, match='manual recovery'):
        decode_recovery_payload(crypto, crypto.encrypt(json.dumps(data, sort_keys=True, separators=(',', ':'))))
