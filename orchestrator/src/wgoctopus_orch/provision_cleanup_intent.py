"""Record and validate durable cleanup intents.

FreshManagementProof is a scoped assertion by a trusted caller immediately after
verification, not durable evidence or an authentication mechanism. The runner
uses the verified snapshot path and retained SSH transport.
"""

import uuid
from dataclasses import dataclass, field
from hashlib import sha256

import asyncssh
from sqlalchemy import select

from . import ssh_identity
from .models import Node, ProvisionCandidate, ProvisionCleanupIntent, ProvisionHandoff
from .provision import SshExecutor
from .provision_bootstrap_cleanup import CleanupRefused, key_identity, plan_key_removal


@dataclass(frozen=True)
class FreshManagementProof:
    node_id: int
    host: str
    port: int
    username: str
    fingerprint: str
    approval: ssh_identity.ApprovedIdentitySnapshot


@dataclass(frozen=True)
class _CleanupSnapshot:
    id: int
    ssh_host: str
    ssh_port: int
    ssh_user: str
    ssh_private_key_enc: str = field(repr=False)
    ssh_public_key: str
    handoff: tuple
    approval: ssh_identity.ApprovedIdentitySnapshot


def _snapshot(session, crypto, node_id, content, *, status='pending'):
    node = session.scalar(select(Node).where(Node.id == node_id).with_for_update())
    try:
        approval = ssh_identity.load_approved_identity_in_session(session, node)
    except (ValueError, AttributeError, TypeError) as exc:
        raise CleanupRefused('approved current node identity is required') from exc
    handoff = session.scalar(select(ProvisionHandoff).where(
        ProvisionHandoff.node_id == node_id).with_for_update())
    if (node is None or handoff is None or handoff.harden_opt_in is not True or
            not handoff.original_host or not handoff.original_port or not handoff.bootstrap_user or
            handoff.status != status or handoff.bootstrap_auth_method != 'publickey' or
            not handoff.bootstrap_public_key):
        raise CleanupRefused('handoff lacks explicit consent or confirmed bootstrap context')
    if ((node.ssh_host, node.ssh_port) != (handoff.original_host, handoff.original_port) or
            not node.ssh_user or node.ssh_user == handoff.bootstrap_user or
            not node.ssh_private_key_enc or not node.ssh_public_key or
            session.get(ProvisionCandidate, node_id) is not None):
        raise CleanupRefused('management credentials or target are inconsistent')
    try:
        private = asyncssh.import_private_key(crypto.decrypt(node.ssh_private_key_enc))
        if key_identity(private.export_public_key()) != key_identity(node.ssh_public_key):
            raise CleanupRefused('management key pair differs')
        bootstrap_fingerprint = asyncssh.import_public_key(
            handoff.bootstrap_public_key).get_fingerprint()
        management_fingerprint = asyncssh.import_public_key(node.ssh_public_key).get_fingerprint()
    except (ValueError, RuntimeError, asyncssh.KeyImportError) as exc:
        raise CleanupRefused('invalid committed credentials') from exc
    plan_key_removal(content, handoff.bootstrap_public_key, node.ssh_public_key)
    snapshot = _CleanupSnapshot(
        node.id, node.ssh_host, node.ssh_port, node.ssh_user, node.ssh_private_key_enc,
        node.ssh_public_key, (handoff.original_host, handoff.original_port,
        handoff.bootstrap_user, handoff.bootstrap_public_key, handoff.bootstrap_auth_method,
        handoff.status, handoff.harden_opt_in), approval)
    return node, handoff, snapshot, bootstrap_fingerprint, management_fingerprint


def _validate_intent_key(intent_key):
    try:
        if not isinstance(intent_key, str) or str(uuid.UUID(intent_key)) != intent_key:
            raise ValueError
    except (ValueError, AttributeError):
        raise CleanupRefused('invalid cleanup intent identifier; manual recovery required') from None


async def verify_and_record_cleanup_intent(session_factory, crypto, settings, node_id, intent_key, content, *, context):
    """Verify management access and record the caller's offline content bytes."""
    _validate_intent_key(intent_key)
    if context is None:
        raise CleanupRefused('cleanup recovery context required')
    if not isinstance(content, bytes):
        raise CleanupRefused('content required')
    with session_factory.begin() as session:
        if session.bind.dialect.name == 'sqlite':
            session.connection().exec_driver_sql('BEGIN IMMEDIATE')
        _, _, snapshot, _, _ = _snapshot(session, crypto, node_id, content)
    executor = SshExecutor(None, crypto=crypto, session_factory=session_factory,
                           node=snapshot, approval=snapshot.approval)
    await executor.verify_management(snapshot, settings)
    record_cleanup_intent(session_factory, crypto, node_id, intent_key, content, None,
                          expected_snapshot=snapshot, context=context)


def record_cleanup_intent(session_factory, crypto, node_id, intent_key, content, proof, *, context, expected_snapshot=None):
    """Commit an intent for the exact preimage without returning an executable plan."""
    _validate_intent_key(intent_key)
    if context is None:
        raise CleanupRefused('cleanup recovery context required')
    if not isinstance(content, bytes) or (expected_snapshot is None and not isinstance(proof, FreshManagementProof)):
        raise CleanupRefused('content and scoped fresh verification required')
    with session_factory.begin() as session:
        if session.bind.dialect.name == 'sqlite':
            session.connection().exec_driver_sql('BEGIN IMMEDIATE')
        node, handoff, snapshot, bootstrap_fingerprint, management_fingerprint = _snapshot(
            session, crypto, node_id, content)
        if expected_snapshot is not None:
            if snapshot != expected_snapshot:
                raise CleanupRefused('management or handoff context changed during verification')
            if proof is None:
                proof = FreshManagementProof(node_id, node.ssh_host, node.ssh_port,
                                             node.ssh_user, management_fingerprint, expected_snapshot.approval)
        if proof != FreshManagementProof(node_id, node.ssh_host, node.ssh_port,
                                         node.ssh_user, management_fingerprint, snapshot.approval):
            raise CleanupRefused('fresh verification does not match management identity')
        postimage, _ = plan_key_removal(content, handoff.bootstrap_public_key, node.ssh_public_key)
        values = {'intent_key': intent_key, 'original_host': handoff.original_host,
                      'original_port': handoff.original_port, 'bootstrap_user': handoff.bootstrap_user,
                      'bootstrap_fingerprint': bootstrap_fingerprint, 'management_user': node.ssh_user,
                      'management_fingerprint': management_fingerprint,
                      'preimage_digest': sha256(content).hexdigest(),
                      'postimage_digest': sha256(postimage).hexdigest()}
        intent = session.get(ProvisionCleanupIntent, node_id)
        if intent is None:
            intent = ProvisionCleanupIntent(node_id=node_id, **values)
            if context is not None:
                import base64
                keys = [sha256(b' '.join(key_identity(key))).hexdigest()
                        for key in (handoff.bootstrap_public_key, node.ssh_public_key)]
                identity = {'intent_id': intent_key, 'context': context, 'keys': keys,
                            'pre': values['preimage_digest'], 'post': values['postimage_digest']}
                try:
                    payload = _canonical({'version': 1, 'node_id': node_id, **identity,
                        'preimage': base64.b64encode(content).decode('ascii'),
                        'postimage': base64.b64encode(postimage).decode('ascii'),
                        'intent_digest': sha256(_canonical(identity).encode()).hexdigest()})
                except (ValueError, TypeError, RecursionError):
                    raise CleanupRefused('invalid cleanup recovery context') from None
                _recovery_plan(session, crypto, intent, payload)
                intent.recovery_payload_enc = crypto.encrypt(payload)
            session.add(intent)
        elif any(getattr(intent, name) != value for name, value in values.items()):
            raise CleanupRefused('recorded intent context or content changed')
        elif context is not None:
            if not intent.recovery_payload_enc:
                raise CleanupRefused('missing cleanup recovery payload; manual recovery required')
            try:
                payload = crypto.decrypt(intent.recovery_payload_enc)
            except (ValueError, RuntimeError, TypeError):
                raise CleanupRefused('invalid cleanup recovery payload') from None
            if _canonical(_recovery_plan(session, crypto, intent, payload).context) != _canonical(context):
                raise CleanupRefused('recorded intent context or content changed')



def _canonical(value):
    import json
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _recovery_plan(session, crypto, intent, payload, *, status='pending'):
    import base64
    import binascii
    import json

    from .provision_cleanup_remote import CleanupPlan

    try:
        if len(payload) > 160000:
            raise ValueError
        data = json.loads(payload)
        if (not isinstance(data, dict) or set(data) != {'version', 'node_id', 'intent_id',
                'context', 'keys', 'preimage', 'postimage', 'pre', 'post', 'intent_digest'}
                or type(data['version']) is not int or data['version'] != 1
                or type(data['node_id']) is not int or data['node_id'] != intent.node_id
                or data['intent_id'] != intent.intent_key or _canonical(data) != payload):
            raise ValueError
        pre = base64.b64decode(data['preimage'], validate=True)
        post = base64.b64decode(data['postimage'], validate=True)
        if (len(pre) > 48000 or len(post) > 48000
                or base64.b64encode(pre).decode('ascii') != data['preimage']
                or base64.b64encode(post).decode('ascii') != data['postimage']):
            raise ValueError
        node, handoff, _, bootstrap_fp, management_fp = _snapshot(session, crypto, intent.node_id, pre, status=status)
        expected_post, _ = plan_key_removal(pre, handoff.bootstrap_public_key, node.ssh_public_key)
        keys = [sha256(b' '.join(key_identity(key))).hexdigest()
                for key in (handoff.bootstrap_public_key, node.ssh_public_key)]
        context = data['context']
        if (not isinstance(context, dict) or set(context) != {'account', 'management_user', 'policy'}
                or context['management_user'] != node.ssh_user
                or not isinstance(context['account'], dict)
                or type(context['account'].get('uid')) is not int
                or type(context['account'].get('gid')) is not int
                or context['account'] != {'name': 'root', 'uid': 0, 'gid': 0, 'home': '/root'}
                or not isinstance(context['policy'], dict)
                or set(context['policy']) != {'usedns', 'authorizedkeyscommand', 'authorizedkeysfile'}
                or context['policy']['usedns'] != 'no'
                or context['policy']['authorizedkeyscommand'] != 'none'
                or context['policy']['authorizedkeysfile'] not in (
                    ['.ssh/authorized_keys'],
                    ['.ssh/authorized_keys', '.ssh/authorized_keys2'])):
            raise ValueError
        identity = {'intent_id': intent.intent_key, 'context': context, 'keys': keys,
                    'pre': sha256(pre).hexdigest(), 'post': sha256(post).hexdigest()}
        if (data['keys'] != keys or data['pre'] != identity['pre'] or data['post'] != identity['post']
                or expected_post != post or data['intent_digest'] != sha256(_canonical(identity).encode()).hexdigest()
                or (intent.original_host, intent.original_port, intent.bootstrap_user,
                    intent.bootstrap_fingerprint, intent.management_user, intent.management_fingerprint,
                    intent.preimage_digest, intent.postimage_digest) !=
                   (handoff.original_host, handoff.original_port, handoff.bootstrap_user,
                    bootstrap_fp, node.ssh_user, management_fp, identity['pre'], identity['post'])):
            raise ValueError
        return CleanupPlan(intent.intent_key, data['intent_digest'], context, pre, post,
                           identity['pre'], identity['post'], tuple(keys),
                           handoff.bootstrap_public_key, node.ssh_public_key)
    except (ValueError, TypeError, KeyError, binascii.Error, UnicodeError, RecursionError):
        raise CleanupRefused('invalid cleanup recovery payload') from None


def load_cleanup_recovery(session_factory, crypto, node_id, intent_key):
    """Load a validated CleanupPlan; legacy intents require manual recovery."""
    _validate_intent_key(intent_key)
    with session_factory.begin() as session:
        if session.bind.dialect.name == 'sqlite':
            session.connection().exec_driver_sql('BEGIN IMMEDIATE')
        intent = session.scalar(select(ProvisionCleanupIntent).where(
            ProvisionCleanupIntent.node_id == node_id).with_for_update())
        if intent is None or intent.intent_key != intent_key:
            raise CleanupRefused('cleanup intent identity mismatch')
        if not intent.recovery_payload_enc:
            raise CleanupRefused('missing cleanup recovery payload; manual recovery required')
        try:
            if len(intent.recovery_payload_enc) > 220000:
                raise ValueError
            payload = crypto.decrypt(intent.recovery_payload_enc)
        except (ValueError, RuntimeError, TypeError):
            raise CleanupRefused('invalid cleanup recovery payload') from None
        return _recovery_plan(session, crypto, intent, payload)
