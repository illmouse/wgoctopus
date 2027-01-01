from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from bind_fixture import push_in_sync
from test_bind_ack_guard import setup_route
from test_verified_bind_ack import Transport, response

from wgoctopus_orch import service
from wgoctopus_orch.models import NodeObserved
from wgoctopus_orch.push import PushStatus, push_node
from wgoctopus_orch.renderer import HopBindUnconfirmed, render_node_state
from wgoctopus_orch.revision_history import current_state


def test_populated_0033_upgrade_preserves_bind_and_observations(tmp_path):
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / 'alembic.ini'))
    config.set_main_option('script_location', str(root / 'migrations'))
    url = f"sqlite:///{tmp_path / 'upgrade.db'}"
    config.set_main_option('sqlalchemy.url', url)
    config.attributes['wgoctopus_explicit_url'] = True
    command.upgrade(config, '0032_provision_handoff')
    engine = create_engine(url)
    try:
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO nodes (id, name, ssh_host, ssh_port, ssh_user, mgmt_mode, agent_port, agent_token_enc, enabled, pinned, created_at) VALUES (1, 'old', '192.0.2.10', 22, 'root', 'push', 18080, 'token', 1, 0, '2026-01-01')"))
            conn.execute(text("INSERT INTO instances (id, name, listen_port, address, private_key_enc, public_key, obfuscation, created_at) VALUES (1, 'wg0', 12000, '10.0.0.1/24', 'key', 'public', '{}', '2026-01-01')"))
            conn.execute(text("INSERT INTO placements (id, instance_id, node_id, role, weight) VALUES (1, 1, 1, 'active', 3)"))
            conn.execute(text("INSERT INTO node_observed (node_id, applied_revision, applied_checksum, healthy, last_error) VALUES (1, 7, 'old-checksum', 1, 'old-error')"))
        command.upgrade(config, '0033_node_identity_bind')
        with engine.begin() as conn:
            assert conn.execute(text('SELECT bind_ip, weight FROM placements')).one() == (None, 3)
            conn.execute(text("UPDATE placements SET bind_ip = '192.0.2.11' WHERE id = 1"))
            conn.execute(text("INSERT INTO node_identities (node_id, trusted_host, trusted_port, trusted_key, revision) VALUES (1, 'old-host', 22, 'host-key', 2)"))
        command.upgrade(config, '0034_placement_bind_ack')
        with engine.connect() as conn:
            assert conn.execute(text('SELECT bind_ip, bind_ack_required, weight FROM placements')).one() == ('192.0.2.11', 0, 3)
        command.upgrade(config, '0035_verified_bind_ack')
        with engine.connect() as conn:
            assert conn.execute(text('SELECT bind_ip, bind_ack_required, weight FROM placements')).one() == ('192.0.2.11', 0, 3)
            assert conn.execute(text('SELECT applied_revision, applied_checksum, healthy, last_error, bind_ack_revision, bind_ack_history_id, bind_ack_history_checksum, bind_ack_agent_checksum, bind_ack_map FROM node_observed')).one() == (7, 'old-checksum', 1, 'old-error', None, None, None, None, None)
            assert conn.execute(text('SELECT trusted_host, trusted_port, trusted_key, revision FROM node_identities')).one() == ('old-host', 22, 'host-key', 2)
            assert conn.execute(text('PRAGMA foreign_key_check')).all() == []
        with engine.begin() as conn:
            conn.execute(text("UPDATE placements SET bind_ack_required = 1"))
            conn.execute(text("UPDATE node_observed SET bind_ack_revision = 7, bind_ack_history_checksum = 'history', bind_ack_agent_checksum = 'agent', bind_ack_map = :value"), {'value': '{"1": "192.0.2.11"}'})
        command.downgrade(config, '0033_node_identity_bind')
        with engine.connect() as conn:
            assert conn.execute(text('SELECT version_num FROM alembic_version')).scalar_one() == '0033_node_identity_bind'
            assert conn.execute(text('SELECT bind_ip, weight FROM placements')).one() == ('192.0.2.11', 3)
            assert conn.execute(text('SELECT applied_revision, applied_checksum, healthy, last_error FROM node_observed')).one() == (7, 'old-checksum', 1, 'old-error')
            assert conn.execute(text('SELECT trusted_host, trusted_port, trusted_key, revision FROM node_identities')).one() == ('old-host', 22, 'host-key', 2)
            assert 'bind_ack_required' not in {row.name for row in conn.execute(text('PRAGMA table_info(placements)'))}
            assert not any(row.name.startswith('bind_ack_') for row in conn.execute(text('PRAGMA table_info(node_observed)')))
            assert conn.execute(text('PRAGMA foreign_key_check')).all() == []
        command.upgrade(config, '0035_verified_bind_ack')
        with engine.connect() as conn:
            assert conn.execute(text('SELECT version_num FROM alembic_version')).scalar_one() == '0035_verified_bind_ack'
            assert conn.execute(text('SELECT bind_ip, bind_ack_required, weight FROM placements')).one() == ('192.0.2.11', 0, 3)
            assert conn.execute(text('SELECT applied_revision, applied_checksum, healthy, last_error, bind_ack_revision, bind_ack_history_id, bind_ack_history_checksum, bind_ack_agent_checksum, bind_ack_map FROM node_observed')).one() == (7, 'old-checksum', 1, 'old-error', None, None, None, None, None)
            assert conn.execute(text('SELECT trusted_host, trusted_port, trusted_key, revision FROM node_identities')).one() == ('old-host', 22, 'host-key', 2)
            assert conn.execute(text('PRAGMA foreign_key_check')).all() == []
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_mixed_agent_upgrade_keeps_legacy_route_but_blocks_unapproved_bind(session, crypto):
    hop, node, instance = setup_route(session, crypto)
    unbound = current_state(session, node.id, crypto)
    old = response({'revision': 0, 'interfaces': []})
    applied = response(unbound)
    del old[1]['runtime_verified']
    del applied[1]['runtime_verified']
    outcome = await push_node(session, node.id, transport=Transport([old, (204, None), applied]), crypto=crypto)
    assert outcome.status == PushStatus.OK
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.10'

    service.set_placement_bind(session, instance.id, node.id, '192.0.2.11', crypto)
    bound = current_state(session, node.id, crypto)
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)
    # The legacy write is blocked before an old agent can accept it.
    outcome = await push_node(session, node.id, transport=Transport([applied]), crypto=crypto)
    assert outcome.status == PushStatus.BLOCKED_DANGEROUS
    observed = session.get(NodeObserved, node.id)
    assert observed is None or observed.bind_ack_revision is None
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)

    outcome = await push_in_sync(session, node.id, transport=Transport([response(bound)]), crypto=crypto)
    assert outcome.status in (PushStatus.OK, PushStatus.UP_TO_DATE)
    assert session.get(NodeObserved, node.id).bind_ack_revision == bound['revision']
    assert render_node_state(session, hop.id, crypto)['hop']['routes'][0]['backend_ip'] == '192.0.2.11'


@pytest.mark.asyncio
async def test_old_agent_rejecting_bind_keeps_hop_blocked(session, crypto):
    hop, node, _ = setup_route(session, crypto, bind_ip='192.0.2.11')
    old = response({'revision': 0, 'interfaces': []})
    del old[1]['runtime_verified']
    result = await push_node(session, node.id, transport=Transport([old]), crypto=crypto)
    assert result.status == PushStatus.BLOCKED_DANGEROUS
    observed = session.get(NodeObserved, node.id)
    assert observed is None or observed.bind_ack_revision is None
    with pytest.raises(HopBindUnconfirmed):
        render_node_state(session, hop.id, crypto)


def test_handoff_upgrade_preserves_existing_records(tmp_path):
    root = Path(__file__).resolve().parents[1]
    config = Config(str(root / 'alembic.ini'))
    config.set_main_option('script_location', str(root / 'migrations'))
    url = f"sqlite:///{tmp_path / 'handoff-upgrade.db'}"
    config.set_main_option('sqlalchemy.url', url)
    config.attributes['wgoctopus_explicit_url'] = True
    command.upgrade(config, '0035_verified_bind_ack')
    engine = create_engine(url)
    try:
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO nodes (id, name, ssh_host, ssh_port, ssh_user, mgmt_mode, agent_port, agent_token_enc, enabled, pinned, created_at) VALUES (1, 'old', '192.0.2.10', 22, 'manager', 'push', 18080, 'token', 1, 0, '2026-01-01')"))
            conn.execute(text("INSERT INTO provision_handoffs (node_id, bootstrap_user, bootstrap_public_key, bootstrap_auth_method, status, original_host, original_port, harden_opt_in) VALUES (1, 'root', 'key', 'publickey', 'completed', '192.0.2.10', 22, 1)"))
        command.upgrade(config, '0038_handoff_management_user')
        with engine.connect() as conn:
            assert conn.execute(text('SELECT node_id, bootstrap_user, bootstrap_public_key, bootstrap_auth_method, status, original_host, original_port, harden_opt_in, management_user FROM provision_handoffs')).one() == (1, 'root', 'key', 'publickey', 'completed', '192.0.2.10', 22, 1, None)
            assert conn.execute(text('PRAGMA foreign_key_check')).all() == []
    finally:
        engine.dispose()


@pytest.mark.asyncio
async def test_legacy_put_and_same_revision_confirm_without_runtime_evidence(session, crypto):
    _, node, _ = setup_route(session, crypto)
    desired = current_state(session, node.id, crypto)
    old = response({'revision': 0, 'interfaces': []})
    legacy_applied = response(desired)
    del old[1]['runtime_verified']
    del legacy_applied[1]['runtime_verified']
    transport = Transport([old, (204, None)])
    assert (await push_node(session, node.id, transport=transport, crypto=crypto)).status == PushStatus.OK
    observed = session.get(NodeObserved, node.id)
    assert observed.applied_revision == desired['revision']
    assert observed.bind_ack_revision == desired['revision']
    for observation in (legacy_applied, response(desired, runtime_verified=False)):
        transport = Transport([observation])
        assert (await push_node(session, node.id, transport=transport, crypto=crypto)).status == PushStatus.UP_TO_DATE
        assert observed.applied_revision == desired['revision']
        assert observed.bind_ack_revision == desired['revision']
