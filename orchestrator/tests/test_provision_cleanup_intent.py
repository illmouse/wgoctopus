from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from threading import Barrier, Lock

import asyncssh
import pytest
from sqlalchemy import event
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch.models import Node, NodeIdentity, ProvisionCleanupIntent, ProvisionHandoff
from wgoctopus_orch.provision_bootstrap_cleanup import CleanupRefused
from wgoctopus_orch.provision_cleanup_intent import FreshManagementProof, record_cleanup_intent
from wgoctopus_orch.ssh_identity import ApprovedIdentitySnapshot

STABLE = {'account': {'name': 'root', 'uid': 0, 'gid': 0, 'home': '/root'}, 'management_user': 'manager', 'policy': {'usedns': 'no', 'authorizedkeyscommand': 'none', 'authorizedkeysfile': ['.ssh/authorized_keys']}}


@pytest.fixture
def context(session, crypto):
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    bootstrap = asyncssh.generate_private_key('ssh-ed25519')
    management = asyncssh.generate_private_key('ssh-ed25519')
    public = management.export_public_key().decode()
    content = b'# preserved\n' + bootstrap.export_public_key() + b'\n'
    with factory.begin() as s:
        node = Node(name='intent', ssh_host='127.0.0.1', ssh_port=22, ssh_user='manager',
                    mgmt_mode='push', agent_token_enc='token', ssh_public_key=public,
                    ssh_private_key_enc=crypto.encrypt(management.export_private_key().decode()))
        s.add(node)
        s.flush()
        node_id = node.id
        host_key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip()
        s.add(NodeIdentity(node_id=node_id, revision=1, trusted_host='127.0.0.1', trusted_port=22,
                           trusted_key=host_key, observed_host='127.0.0.1', observed_port=22, observed_key=host_key))
        s.add(ProvisionHandoff(node_id=node_id, bootstrap_user='root',
              bootstrap_public_key=bootstrap.export_public_key().decode(),
              bootstrap_auth_method='publickey', status='pending', original_host='127.0.0.1',
              original_port=22, harden_opt_in=True))
    approval = ApprovedIdentitySnapshot(node_id, '127.0.0.1', '127.0.0.1', 22, host_key, 1)
    proof = FreshManagementProof(node_id, '127.0.0.1', 22, 'manager', management.get_fingerprint(), approval)
    return factory, crypto, node_id, content, proof


def record(context, key='11111111-1111-4111-8111-111111111111', content=None, proof=None):
    factory, crypto, node_id, original, original_proof = context
    return record_cleanup_intent(factory, crypto, node_id, key,
                                 original if content is None else content,
                                 original_proof if proof is None else proof, context=STABLE)


@pytest.mark.parametrize('key', ['legacy-id', 'AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA', None])
def test_invalid_intent_identifiers_fail_closed(context, key):
    from wgoctopus_orch.provision_cleanup_intent import load_cleanup_recovery

    factory, crypto, node_id, _, _ = context
    with pytest.raises(CleanupRefused, match='manual recovery'):
        record(context, key)
    with pytest.raises(CleanupRefused, match='manual recovery'):
        load_cleanup_recovery(factory, crypto, node_id, key)


def test_persists_exact_digests_and_retries(context):
    record(context)
    record(context)
    factory, _, node_id, content, _ = context
    with factory() as s:
        intent = s.get(ProvisionCleanupIntent, node_id)
        assert intent.preimage_digest == sha256(content).hexdigest()
        assert intent.postimage_digest == sha256(b'# preserved\n\n').hexdigest()
        assert intent.bootstrap_user == 'root'
        assert intent.management_user == 'manager'
    for key, changed in [('other', content), ('11111111-1111-4111-8111-111111111111', content + b'# drift\n'),
                         ('11111111-1111-4111-8111-111111111111', b'# preserved\n')]:
        with pytest.raises(CleanupRefused):
            record(context, key, changed)


@pytest.mark.parametrize('field,value', [
    ('harden_opt_in', False), ('harden_opt_in', None), ('original_host', None),
    ('original_port', None), ('bootstrap_auth_method', 'unknown'),
    ('bootstrap_auth_method', 'password'), ('bootstrap_public_key', None),
    ('bootstrap_user', 'manager'), ('status', 'protected'),
])
def test_refuses_untrusted_handoff(context, field, value):
    factory, _, node_id, _, _ = context
    with factory.begin() as s:
        setattr(s.get(ProvisionHandoff, node_id), field, value)
    with pytest.raises(CleanupRefused):
        record(context)
    with factory() as s:
        assert s.get(ProvisionCleanupIntent, node_id) is None


@pytest.mark.parametrize('field,value', [('ssh_host', 'drift'), ('ssh_port', 23),
                                         ('ssh_private_key_enc', None), ('ssh_public_key', None)])
def test_refuses_management_drift(context, field, value):
    factory, _, node_id, _, _ = context
    with factory.begin() as s:
        setattr(s.get(Node, node_id), field, value)
    with pytest.raises(CleanupRefused):
        record(context)


def test_refuses_missing_key_bad_proof_and_shared_key(context):
    with pytest.raises(CleanupRefused):
        record(context, '')
    with pytest.raises(CleanupRefused):
        record(context, proof=replace(context[4], host='other'))
    factory, _, node_id, _, _ = context
    with factory.begin() as s:
        s.get(ProvisionHandoff, node_id).bootstrap_public_key = s.get(Node, node_id).ssh_public_key
    with pytest.raises(CleanupRefused):
        record(context)


def test_failed_commit_rolls_back_and_retry_succeeds(context):
    def fail_insert(mapper, connection, target):
        raise RuntimeError('failed write')

    event.listen(ProvisionCleanupIntent, 'before_insert', fail_insert)
    try:
        with pytest.raises(RuntimeError):
            record(context)
    finally:
        event.remove(ProvisionCleanupIntent, 'before_insert', fail_insert)
    with context[0]() as s:
        assert s.get(ProvisionCleanupIntent, context[2]) is None

    record(context)
    factory, _, node_id, content, _ = context
    with factory() as s:
        intents = s.query(ProvisionCleanupIntent).all()
        assert len(intents) == 1
        assert intents[0].node_id == node_id
        assert intents[0].intent_key == '11111111-1111-4111-8111-111111111111'
        assert intents[0].preimage_digest == sha256(content).hexdigest()
        assert intents[0].postimage_digest == sha256(b'# preserved\n\n').hexdigest()


@pytest.mark.parametrize('conflict', ['none', 'key', 'content'])
def test_concurrent_intents_are_immutable(context, conflict):
    factory, _, node_id, content, _ = context
    requests = [('11111111-1111-4111-8111-111111111111', content), (
        '22222222-2222-4222-8222-222222222222' if conflict == 'key' else '11111111-1111-4111-8111-111111111111',
        content + b'# drift\n' if conflict == 'content' else content,
    )]
    start = Barrier(2, timeout=5)
    checked_out = Barrier(2, timeout=5)
    connection_ids = set()
    connection_lock = Lock()

    def synchronize_connections(dbapi_connection, connection_record, connection_proxy):
        with connection_lock:
            connection_ids.add(id(dbapi_connection))
        checked_out.wait()

    def submit(request):
        start.wait()
        try:
            record(context, *request)
            return 'success'
        except CleanupRefused:
            return 'refused'

    engine = factory.kw['bind']
    event.listen(engine, 'checkout', synchronize_connections)
    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(submit, request) for request in requests]
            results = [future.result(timeout=15) for future in futures]
    finally:
        event.remove(engine, 'checkout', synchronize_connections)

    assert len(connection_ids) == 2
    assert results.count('success') == (2 if conflict == 'none' else 1)
    assert results.count('refused') == (0 if conflict == 'none' else 1)
    winner = requests[results.index('success')]
    with factory() as s:
        intents = s.query(ProvisionCleanupIntent).all()
        assert len(intents) == 1
        assert intents[0].node_id == node_id
        assert intents[0].intent_key == winner[0]
        assert intents[0].preimage_digest == sha256(winner[1]).hexdigest()
        expected = b'# preserved\n\n' + (b'# drift\n' if winner[1] != content else b'')
        assert intents[0].postimage_digest == sha256(expected).hexdigest()


@pytest.mark.asyncio
async def test_verified_service_records_after_verifier(context, monkeypatch):
    from wgoctopus_orch.provision_cleanup_intent import (
        SshExecutor,
        verify_and_record_cleanup_intent,
    )

    factory, crypto, node_id, content, _ = context
    calls = []
    with factory() as s:
        s_key = s.get(NodeIdentity, node_id).trusted_key

    async def verify(self, snapshot, settings):
        assert self.crypto is crypto
        assert self.session_factory is factory
        assert self.node == snapshot
        assert self.approval.node_id == node_id
        assert self.approval.public_key == s_key
        assert snapshot.ssh_user == 'manager'
        assert snapshot.ssh_private_key_enc not in repr(snapshot)
        with factory() as s:
            assert s.get(ProvisionCleanupIntent, node_id) is None
        calls.append(settings)

    monkeypatch.setattr(SshExecutor, 'verify_management', verify)
    await verify_and_record_cleanup_intent(factory, crypto, 'settings', node_id, '11111111-1111-4111-8111-111111111111', content, context=STABLE)
    assert calls == ['settings']
    with factory() as s:
        assert s.get(ProvisionCleanupIntent, node_id) is not None


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', [RuntimeError('ssh failed'), RuntimeError('sudo failed'),
                                     __import__('asyncio').CancelledError()])
async def test_verified_service_failure_records_nothing(context, monkeypatch, failure):
    from wgoctopus_orch.provision_cleanup_intent import (
        SshExecutor,
        verify_and_record_cleanup_intent,
    )

    async def verify(self, snapshot, settings):
        raise failure

    monkeypatch.setattr(SshExecutor, 'verify_management', verify)
    factory, crypto, node_id, content, _ = context
    with pytest.raises(type(failure)):
        await verify_and_record_cleanup_intent(factory, crypto, None, node_id, '11111111-1111-4111-8111-111111111111', content, context=STABLE)
    with factory() as s:
        assert s.get(ProvisionCleanupIntent, node_id) is None


@pytest.mark.asyncio
@pytest.mark.parametrize('model,field,value', [
    (Node, 'ssh_user', 'different'),
    (Node, 'ssh_private_key_enc', 'changed'),
    (ProvisionHandoff, 'bootstrap_user', 'different'),
    (ProvisionHandoff, 'bootstrap_public_key', 'invalid'),
    (ProvisionHandoff, 'status', 'protected'),
    (ProvisionHandoff, 'harden_opt_in', False),
])
async def test_verified_service_refuses_drift(context, monkeypatch, model, field, value):
    from wgoctopus_orch.provision_cleanup_intent import (
        SshExecutor,
        verify_and_record_cleanup_intent,
    )

    factory, crypto, node_id, content, _ = context

    async def verify(self, snapshot, settings):
        with factory.begin() as s:
            setattr(s.get(model, node_id), field, value)

    monkeypatch.setattr(SshExecutor, 'verify_management', verify)
    with pytest.raises((CleanupRefused, ValueError)):
        await verify_and_record_cleanup_intent(factory, crypto, None, node_id, '11111111-1111-4111-8111-111111111111', content, context=STABLE)
    with factory() as s:
        assert s.get(ProvisionCleanupIntent, node_id) is None


@pytest.mark.asyncio
async def test_verified_service_rejects_before_network(context, monkeypatch):
    from wgoctopus_orch.provision_cleanup_intent import (
        SshExecutor,
        verify_and_record_cleanup_intent,
    )

    factory, crypto, node_id, content, _ = context
    with factory.begin() as s:
        s.get(ProvisionHandoff, node_id).harden_opt_in = False

    async def verify(self, snapshot, settings):
        pytest.fail('verification must not run')

    monkeypatch.setattr(SshExecutor, 'verify_management', verify)
    with pytest.raises(CleanupRefused):
        await verify_and_record_cleanup_intent(factory, crypto, None, node_id, '11111111-1111-4111-8111-111111111111', content, context=STABLE)


@pytest.mark.asyncio
async def test_verified_service_rolls_back_failed_insert(context, monkeypatch):
    from wgoctopus_orch.provision_cleanup_intent import (
        SshExecutor,
        verify_and_record_cleanup_intent,
    )

    async def verify(self, snapshot, settings):
        pass

    def fail_insert(mapper, connection, target):
        raise RuntimeError('failed write')

    monkeypatch.setattr(SshExecutor, 'verify_management', verify)
    factory, crypto, node_id, content, _ = context
    event.listen(ProvisionCleanupIntent, 'before_insert', fail_insert)
    try:
        with pytest.raises(RuntimeError):
            await verify_and_record_cleanup_intent(factory, crypto, None, node_id, '11111111-1111-4111-8111-111111111111', content, context=STABLE)
    finally:
        event.remove(ProvisionCleanupIntent, 'before_insert', fail_insert)
    with factory() as s:
        assert s.get(ProvisionCleanupIntent, node_id) is None


@pytest.mark.asyncio
async def test_verified_service_loopback_records_intent(context, tmp_path):
    from types import SimpleNamespace

    from wgoctopus_orch.provision_cleanup_intent import verify_and_record_cleanup_intent

    factory, crypto, node_id, content, proof = context
    host_key = asyncssh.generate_private_key('ssh-ed25519')
    authenticated = []
    commands = []

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == 'manager' and key.get_fingerprint() == proof.fingerprint

        def auth_completed(self):
            authenticated.append(True)

    async def process_handler(process):
        commands.append(process.command)
        process.exit(0)

    listener = await asyncssh.listen('127.0.0.1', 0, server_factory=Server,
                                     server_host_keys=[host_key], process_factory=process_handler)
    try:
        port = listener.get_port()
        known_hosts = tmp_path / 'known_hosts'
        known_hosts.write_text(f'[127.0.0.1]:{port} {host_key.export_public_key().decode().strip()}\n')
        settings = SimpleNamespace(ssh_connect_timeout=5, ssh_known_hosts=str(known_hosts), ssh_tofu=False)
        with factory.begin() as s:
            node = s.get(Node, node_id)
            handoff = s.get(ProvisionHandoff, node_id)
            node.ssh_host = handoff.original_host = '127.0.0.1'
            node.ssh_port = handoff.original_port = port
            identity = s.get(NodeIdentity, node_id)
            identity.trusted_host = identity.observed_host = '127.0.0.1'
            identity.trusted_port = identity.observed_port = port
            identity.trusted_key = identity.observed_key = host_key.export_public_key().decode().strip()
            bootstrap_fingerprint = asyncssh.import_public_key(handoff.bootstrap_public_key).get_fingerprint()
        await verify_and_record_cleanup_intent(factory, crypto, settings, node_id, '11111111-1111-4111-8111-111111111111', content, context=STABLE)
        assert authenticated == [True]
        assert commands == ['sudo -n true']
        with factory() as s:
            intent = s.get(ProvisionCleanupIntent, node_id)
            assert (intent.node_id, intent.intent_key, intent.original_host, intent.original_port) == (
                node_id, '11111111-1111-4111-8111-111111111111', '127.0.0.1', port)
            assert (intent.bootstrap_user, intent.bootstrap_fingerprint) == ('root', bootstrap_fingerprint)
            assert (intent.management_user, intent.management_fingerprint) == ('manager', proof.fingerprint)
            assert intent.preimage_digest == sha256(content).hexdigest()
            assert intent.postimage_digest == sha256(b'# preserved\n\n').hexdigest()
    finally:
        listener.close()
        await listener.wait_closed()


def test_encrypted_recovery_and_drift(context):
    from wgoctopus_orch.provision_cleanup_intent import load_cleanup_recovery

    factory, crypto, node_id, content, proof = context
    stable = STABLE
    record_cleanup_intent(factory, crypto, node_id, '11111111-1111-4111-8111-111111111111', content, proof, context=stable)
    factory.kw['bind'].dispose()
    plan = load_cleanup_recovery(factory, crypto, node_id, '11111111-1111-4111-8111-111111111111')
    assert plan.preimage == content
    assert plan.postimage == b'# preserved\n\n'
    assert plan.context == stable
    with factory.begin() as s:
        intent = s.get(ProvisionCleanupIntent, node_id)
        assert content.decode() not in intent.recovery_payload_enc
        intent.preimage_digest = '0' * 64
    with pytest.raises(CleanupRefused):
        load_cleanup_recovery(factory, crypto, node_id, '11111111-1111-4111-8111-111111111111')


def test_missing_or_corrupt_recovery(context):
    from wgoctopus_orch.provision_cleanup_intent import load_cleanup_recovery

    record(context)
    factory, crypto, node_id, _, _ = context
    with factory.begin() as s:
        s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc = None
    with pytest.raises(CleanupRefused, match='missing cleanup recovery'):
        load_cleanup_recovery(factory, crypto, node_id, '11111111-1111-4111-8111-111111111111')
    with factory.begin() as s:
        s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc = 'invalid'
    with pytest.raises(CleanupRefused, match='invalid cleanup recovery'):
        load_cleanup_recovery(factory, crypto, node_id, '11111111-1111-4111-8111-111111111111')


def test_recovery_file_database_contains_no_plaintext(context):
    from wgoctopus_orch.db import make_engine
    from wgoctopus_orch.provision_cleanup_intent import load_cleanup_recovery

    factory, crypto, node_id, content, _ = context
    record(context)
    engine = factory.kw['bind']
    path = engine.url.database
    engine.dispose()
    with open(path, 'rb') as db:
        assert content not in db.read()
    reopened = make_engine(f'sqlite:///{path}')
    try:
        plan = load_cleanup_recovery(sessionmaker(bind=reopened), crypto, node_id, '11111111-1111-4111-8111-111111111111')
        assert plan.preimage == content
        assert plan.postimage == b'# preserved\n\n'
        assert plan.context == STABLE
    finally:
        reopened.dispose()


def test_commit_failure_rolls_back_complete_intent(context):
    factory, _, node_id, _, _ = context
    engine = factory.kw['bind']

    def fail_commit(connection):
        raise RuntimeError('commit failed')

    event.listen(engine, 'commit', fail_commit)
    try:
        with pytest.raises(RuntimeError, match='commit failed'):
            record(context)
    finally:
        event.remove(engine, 'commit', fail_commit)
    with factory() as session:
        assert session.get(ProvisionCleanupIntent, node_id) is None


@pytest.mark.parametrize('field,value', [
    ('pre', '0' * 64), ('post', '0' * 64), ('intent_digest', '0' * 64),
    ('preimage', 'YQ=='), ('postimage', 'YQ=='), ('node_id', True),
])
def test_recovery_rejects_tampered_payload(context, field, value):
    import json

    from wgoctopus_orch.provision_cleanup_intent import load_cleanup_recovery

    record(context)
    factory, crypto, node_id, _, _ = context
    with factory.begin() as session:
        intent = session.get(ProvisionCleanupIntent, node_id)
        payload = json.loads(crypto.decrypt(intent.recovery_payload_enc))
        payload[field] = value
        intent.recovery_payload_enc = crypto.encrypt(json.dumps(payload, sort_keys=True, separators=(',', ':')))
    with pytest.raises(CleanupRefused):
        load_cleanup_recovery(factory, crypto, node_id, '11111111-1111-4111-8111-111111111111')


@pytest.mark.parametrize('field,value', [('uid', False), ('gid', False), ('home', '/other')])
def test_rejects_invalid_context(context, field, value):
    from copy import deepcopy

    factory, crypto, node_id, content, proof = context
    changed = deepcopy(STABLE)
    changed['account'][field] = value
    with pytest.raises(CleanupRefused):
        record_cleanup_intent(factory, crypto, node_id, '11111111-1111-4111-8111-111111111111', content, proof, context=changed)
    with factory() as session:
        assert session.get(ProvisionCleanupIntent, node_id) is None


def test_recovery_rejects_database_target_drift(context):
    from wgoctopus_orch.provision_cleanup_intent import load_cleanup_recovery

    record(context)
    factory, crypto, node_id, _, _ = context
    with factory.begin() as session:
        session.get(ProvisionCleanupIntent, node_id).original_host = 'other'
    with pytest.raises(CleanupRefused):
        load_cleanup_recovery(factory, crypto, node_id, '11111111-1111-4111-8111-111111111111')


def test_migration_0032_round_trip(tmp_path):
    from pathlib import Path

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, inspect

    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / 'alembic.ini'))
    config.set_main_option('script_location', str(root / 'migrations'))
    url = f"sqlite:///{tmp_path / 'migration.db'}"
    config.set_main_option('sqlalchemy.url', url)
    command.upgrade(config, '0031_client_parameters')
    engine = create_engine(url)
    try:
        assert 'provision_cleanup_intents' not in inspect(engine).get_table_names()
        command.upgrade(config, '0032_provision_handoff')
        tables = inspect(engine).get_table_names()
        assert {'provision_handoffs', 'provision_candidates', 'provision_cleanup_intents'} <= set(tables)
        columns = {column['name']: column for column in inspect(engine).get_columns('provision_cleanup_intents')}
        assert columns['recovery_payload_enc']['nullable']
        command.downgrade(config, '0031_client_parameters')
        assert not {'provision_handoffs', 'provision_candidates', 'provision_cleanup_intents'} & set(inspect(engine).get_table_names())
        command.upgrade(config, '0032_provision_handoff')
        assert 'provision_cleanup_intents' in inspect(engine).get_table_names()
    finally:
        engine.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize('drift', ['revision', 'key', 'observed', 'address'])
async def test_verified_service_refuses_identity_drift_preserving_intent(context, monkeypatch, drift):
    from wgoctopus_orch.provision_cleanup_intent import (
        SshExecutor,
        verify_and_record_cleanup_intent,
    )

    factory, crypto, node_id, content, proof = context
    record(context)
    with factory() as s:
        original = s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc

    async def verify(self, snapshot, settings):
        assert self.approval == proof.approval == snapshot.approval
        with factory.begin() as s:
            identity = s.get(NodeIdentity, node_id)
            if drift == 'revision':
                identity.revision += 1
            elif drift == 'key':
                key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip()
                identity.trusted_key = identity.observed_key = key
            elif drift == 'observed':
                identity.observed_key = asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip()
            else:
                s.get(Node, node_id).ssh_host = '192.0.2.1'

    monkeypatch.setattr(SshExecutor, 'verify_management', verify)
    with pytest.raises(CleanupRefused):
        await verify_and_record_cleanup_intent(factory, crypto, None, node_id,
            '11111111-1111-4111-8111-111111111111', content, context=STABLE)
    with factory() as s:
        assert s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc == original
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
        identity = s.get(NodeIdentity, node_id)
        if drift == 'revision':
            assert identity.revision == proof.approval.revision + 1
        elif drift == 'key':
            assert identity.trusted_key != proof.approval.public_key
        elif drift == 'observed':
            assert identity.observed_key != proof.approval.public_key
        else:
            assert s.get(Node, node_id).ssh_host == '192.0.2.1'


def test_missing_proof_approval_refused(context):
    with pytest.raises(CleanupRefused):
        record(context, proof=replace(context[4], approval=None))


@pytest.mark.asyncio
@pytest.mark.parametrize('drift', ['before', 'after'])
async def test_transport_refuses_executor_approval_drift(context, drift):
    from types import SimpleNamespace

    from wgoctopus_orch.provision_cleanup_transport import CleanupTransport, Snapshot

    factory, crypto, node_id, content, proof = context
    calls = []

    async def verify(snapshot, settings):
        calls.append(snapshot.approval)
        if drift == 'after':
            with factory.begin() as s:
                s.get(NodeIdentity, node_id).revision += 1

    executor = SimpleNamespace(approval=proof.approval, verify_management=verify)
    transport = CleanupTransport(factory, crypto, None, executor, None)
    transport.node_id = node_id
    snapshot = Snapshot(content, '', '', STABLE)
    if drift == 'before':
        with factory.begin() as s:
            s.get(NodeIdentity, node_id).revision += 1
    with pytest.raises(CleanupRefused):
        await transport.record_intent(snapshot, '', '')
    assert calls == ([] if drift == 'before' else [proof.approval])
    with factory() as s:
        assert s.get(ProvisionCleanupIntent, node_id) is None
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
        assert s.get(NodeIdentity, node_id).revision == proof.approval.revision + 1


@pytest.mark.parametrize('drift', ['revision', 'trusted_key', 'observed_key', 'host', 'port'])
def test_persisted_approval_rejects_recovery_drift(context, drift):
    from wgoctopus_orch.provision_cleanup_intent import load_cleanup_recovery
    from wgoctopus_orch.provision_cleanup_payload import decode_recovery_payload

    record(context)
    factory, crypto, node_id, _, proof = context
    key = '11111111-1111-4111-8111-111111111111'
    with factory.begin() as s:
        intent = s.get(ProvisionCleanupIntent, node_id)
        encrypted = intent.recovery_payload_enc
        assert decode_recovery_payload(crypto, encrypted).approval == proof.approval
        identity = s.get(NodeIdentity, node_id)
        node = s.get(Node, node_id)
        if drift == 'revision':
            identity.revision += 1
        elif drift in ('trusted_key', 'observed_key'):
            setattr(identity, drift, asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip())
        elif drift == 'host':
            node.ssh_host = '127.0.0.2'
        else:
            node.ssh_port = 2222
    with pytest.raises(CleanupRefused):
        load_cleanup_recovery(factory, crypto, node_id, key)
    with factory() as s:
        assert s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc == encrypted
        assert s.get(ProvisionHandoff, node_id).status == 'pending'


@pytest.mark.parametrize('version', [1, 3, None])
def test_unbound_recovery_requires_manual_recovery(context, version):
    import json

    from wgoctopus_orch.provision_cleanup_intent import load_cleanup_recovery

    record(context)
    factory, crypto, node_id, _, _ = context
    with factory.begin() as s:
        intent = s.get(ProvisionCleanupIntent, node_id)
        data = json.loads(crypto.decrypt(intent.recovery_payload_enc))
        if version is None:
            del data['approval']
        else:
            data['version'] = version
        intent.recovery_payload_enc = crypto.encrypt(json.dumps(data, sort_keys=True, separators=(',', ':')))
    with pytest.raises(CleanupRefused, match='manual recovery'):
        load_cleanup_recovery(factory, crypto, node_id, '11111111-1111-4111-8111-111111111111')


@pytest.mark.asyncio
@pytest.mark.parametrize('drift', ['revision', 'trusted_key', 'observed_key', 'host', 'port'])
async def test_completion_rejects_new_approval_even_after_verification(context, drift):
    from types import SimpleNamespace

    from wgoctopus_orch.provision_cleanup_intent import _snapshot, load_cleanup_recovery
    from wgoctopus_orch.provision_cleanup_transport import CleanupTransport, Snapshot

    record(context)
    factory, crypto, node_id, content, proof = context
    key = '11111111-1111-4111-8111-111111111111'
    transport = CleanupTransport(factory, crypto, None, SimpleNamespace(approval=proof.approval), None)
    transport.node_id = node_id
    transport.plan = load_cleanup_recovery(factory, crypto, node_id, key)
    with factory.begin() as s:
        s.connection().exec_driver_sql('BEGIN IMMEDIATE')
        _, _, transport.verified_snapshot, _, _ = _snapshot(s, crypto, node_id, content)
    with factory.begin() as s:
        identity = s.get(NodeIdentity, node_id)
        node = s.get(Node, node_id)
        if drift == 'revision':
            identity.revision += 1
        elif drift in ('trusted_key', 'observed_key'):
            setattr(identity, drift, asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip())
        elif drift == 'host':
            node.ssh_host = '127.0.0.2'
        else:
            node.ssh_port = 2222
        encrypted = s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc
    with pytest.raises(CleanupRefused):
        await transport.completed(Snapshot(content, '', '', STABLE), key, transport.plan.post)
    with factory() as s:
        if drift == 'revision':
            assert s.get(NodeIdentity, node_id).revision == proof.approval.revision + 1
        assert s.get(ProvisionHandoff, node_id).status == 'pending'
        assert s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc == encrypted


@pytest.mark.parametrize('drift', ['revision', 'trusted_key', 'observed_key', 'host', 'port'])
def test_completed_retry_approval_drift(context, drift):
    from wgoctopus_orch.provision import ProvisionError, validate_completed_handoff
    record(context)
    factory, crypto, node_id, _, _ = context
    fields = ('ssh_host', 'ssh_port', 'ssh_user', 'ssh_private_key_enc', 'ssh_public_key', 'ssh_key_id', 'ssh_password_enc', 'mgmt_mode')
    with factory.begin() as s:
        s.get(ProvisionHandoff, node_id).status = 'completed'
        node = s.get(Node, node_id)
        identity = s.get(NodeIdentity, node_id)
        encrypted = s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc
        if drift == 'revision':
            identity.revision += 1
        elif drift in ('trusted_key', 'observed_key'):
            setattr(identity, drift, asyncssh.generate_private_key('ssh-ed25519').export_public_key().decode().strip())
        elif drift == 'host':
            node.ssh_host = '127.0.0.2'
        else:
            node.ssh_port = 2222
        snapshot = {field: getattr(node, field) for field in fields}
    with pytest.raises(ProvisionError, match='manual reconciliation'), factory.begin() as s:
        s.connection().exec_driver_sql('BEGIN IMMEDIATE')
        validate_completed_handoff(s, node_id, snapshot, crypto)
    with factory() as s:
        assert s.get(ProvisionHandoff, node_id).status == 'completed'
        assert s.get(ProvisionCleanupIntent, node_id).recovery_payload_enc == encrypted
