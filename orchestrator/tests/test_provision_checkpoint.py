import pytest

from wgoctopus_orch.models import Node, ProvisionJob, ProvisionStep
from wgoctopus_orch.provision_checkpoint import CheckpointError, restore_checkpoints


@pytest.fixture
def journals(session):
    node = Node(name="checkpoint", ssh_host="host", ssh_user="root",
                mgmt_mode="push", agent_token_enc="token")
    session.add(node)
    session.flush()
    parent = ProvisionJob(node_id=node.id, state="failed", options={"harden": True},
                          checkpoint_context="recorded-context")
    session.add(parent)
    session.flush()
    child = ProvisionJob(node_id=node.id, state="queued", options={"harden": True},
                         run_kind="retry", retry_of_job_id=parent.id,
                         checkpoint_context="recorded-context")
    session.add(child)
    session.flush()
    names = ["detect", "packages", "host security"]
    source = [ProvisionStep(job_id=parent.id, seq=i, name=name, state=state, log="old")
              for i, (name, state) in enumerate(zip(names, ("ok", "skipped", "failed")))]
    target = [ProvisionStep(job_id=child.id, seq=i, name=name, state="pending", log="")
              for i, name in enumerate(names)]
    source[0].outputs = {"distro": "debian", "arch": "x86_64"}
    session.add_all(source + target)
    session.flush()
    return parent, child, source, target


def test_restore_completed_prefix_and_cleanup(session, journals):
    _, child, source, target = journals
    assert restore_checkpoints(session, child.id) == {"distro": "debian", "arch": "x86_64"}
    assert [row.state for row in target] == ["ok", "skipped", "pending"]
    assert target[0].outputs == source[0].outputs
    assert target[0].outputs is not source[0].outputs
    assert target[0].log == ""
    session.flush()
    session.expire_all()
    assert session.get(ProvisionStep, target[0].id).state == "ok"


@pytest.mark.parametrize("change", ["lineage", "node", "options", "parent_state",
                                    "order", "sequence", "target", "output",
                                    "type", "mutation", "state_order"])
def test_invalid_journals_do_not_copy(session, journals, change):
    parent, child, source, target = journals
    if change == "lineage":
        child.run_kind = None
    elif change == "node":
        child.node_id = parent.node_id + 100
    elif change == "options":
        child.options = {}
    elif change == "parent_state":
        parent.state = "succeeded"
    elif change == "order":
        target[1].name = "different"
    elif change == "sequence":
        target[1].seq = 10
    elif change == "target":
        target[2].log = "already used"
    elif change == "output":
        source[0].outputs = {"ssh_private_key": "secret"}
    elif change == "type":
        source[0].outputs = {"arch": 1}
    elif change == "mutation":
        source[1].state, source[2].state = "failed", "pending"
    elif change == "state_order":
        source[1].state, source[2].state = "pending", "ok"
    with session.no_autoflush, pytest.raises(CheckpointError):
        restore_checkpoints(session, child.id)
    assert all(step.state == "pending" and step.outputs is None for step in target)


@pytest.mark.parametrize("parent_context,child_context", [(None, None), ("recorded-context", "different")])
def test_restore_rejects_missing_or_changed_context(session, journals, parent_context, child_context):
    parent, child, _, target = journals
    parent.checkpoint_context = parent_context
    child.checkpoint_context = child_context
    with session.no_autoflush, pytest.raises(CheckpointError, match="context"):
        restore_checkpoints(session, child.id)
    assert all(step.state == "pending" and step.outputs is None for step in target)


def test_read_only_failure_can_retry(session, journals):
    _, child, source, target = journals
    source[0].state = "failed"
    source[1].state = source[2].state = "pending"
    assert restore_checkpoints(session, child.id) == {}
    assert all(step.state == "pending" for step in target)


def test_explicit_historical_association_does_not_infer_retry_trust(session, journals):
    from wgoctopus_orch.models import ProvisionHandoff
    from wgoctopus_orch.provision_checkpoint import associate_historical_handoff

    parent, child, source, _ = journals
    child.state = "failed"
    parent.checkpoint_context = None
    handoff = ProvisionHandoff(node_id=parent.node_id, bootstrap_user="root",
                               bootstrap_auth_method="unknown", status="manual_action")
    session.add(handoff)
    session.flush()
    associate_historical_handoff(session, parent.node_id, parent.id)
    assert handoff.origin_job_id == parent.id
    assert (handoff.status, handoff.bootstrap_auth_method, handoff.harden_opt_in) == (
        "manual_action", "unknown", None)
    assert parent.checkpoint_context is None and parent.run_kind is None
    assert source[0].outputs == {"distro": "debian", "arch": "x86_64"}
    with pytest.raises(CheckpointError):
        associate_historical_handoff(session, parent.node_id, parent.id)


@pytest.mark.parametrize("damage", ["foreign", "active", "origin", "context", "kind", "state"])
def test_historical_association_refuses_unsafe_state(session, journals, damage):
    from wgoctopus_orch.models import ProvisionHandoff
    from wgoctopus_orch.provision_checkpoint import associate_historical_handoff

    parent, child, _, _ = journals
    child.state = "failed"
    parent.checkpoint_context = None
    handoff = ProvisionHandoff(node_id=parent.node_id, bootstrap_user="root",
                               bootstrap_auth_method="unknown", status="manual_action")
    session.add(handoff)
    session.flush()
    if damage == "foreign":
        parent.node_id += 100
    elif damage == "active":
        child.state = "queued"
        session.flush()
    elif damage == "origin":
        handoff.origin_job_id = child.id
    elif damage == "context":
        parent.checkpoint_context = "already recorded"
    elif damage == "kind":
        parent.run_kind = "fresh"
    elif damage == "state":
        parent.state = "succeeded"
    original = handoff.origin_job_id
    with session.no_autoflush, pytest.raises(CheckpointError):
        associate_historical_handoff(session, handoff.node_id, parent.id)
    assert handoff.origin_job_id == original


def test_pre_outputs_migration_preserves_historical_handoff(tmp_path):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, text

    url = f"sqlite:///{tmp_path / 'historical.db'}"
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", url)
    command.upgrade(config, "0035_verified_bind_ack")
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("PRAGMA foreign_keys=ON"))
        conn.execute(text("INSERT INTO nodes (id, name, ssh_host, ssh_port, ssh_user, mgmt_mode, agent_port, agent_token_enc, protected, enabled, pinned, created_at) VALUES (1, 'historical', 'host', 22, 'root', 'push', 18080, 'token', 0, 1, 0, CURRENT_TIMESTAMP)"))
        conn.execute(text("INSERT INTO provision_jobs (id, node_id, state, options, created_at) VALUES (16, 1, 'failed', '{}', CURRENT_TIMESTAMP)"))
        conn.execute(text("INSERT INTO provision_steps (job_id, seq, name, state, log) VALUES (16, 0, 'management user', 'ok', 'historical')"))
        conn.execute(text("INSERT INTO provision_handoffs (node_id, bootstrap_user, bootstrap_auth_method, status, original_host, original_port, harden_opt_in) VALUES (1, 'root', 'unknown', 'manual_action', 'host', 22, NULL)"))
        conn.execute(text("INSERT INTO provision_candidates (node_id, bootstrap_auth_policy, context_hash, public_key, fingerprint, private_key_enc) VALUES (1, 'mixed', 'context', 'public', 'fingerprint', 'encrypted')"))
        conn.execute(text("INSERT INTO provision_cleanup_intents (node_id, intent_key, original_host, original_port, bootstrap_user, bootstrap_fingerprint, management_user, management_fingerprint, preimage_digest, postimage_digest, recovery_payload_enc) VALUES (1, 'intent', 'host', 22, 'root', 'bootstrap', 'manager', 'management', 'pre', 'post', 'encrypted')"))
    command.upgrade(config, "head")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT origin_job_id, bootstrap_auth_method, status, harden_opt_in FROM provision_handoffs")).one() == (None, 'unknown', 'manual_action', None)
        assert conn.execute(text("SELECT run_kind, retry_of_job_id, checkpoint_context FROM provision_jobs WHERE id=16")).one() == (None, None, None)
        assert conn.execute(text("SELECT state, log, outputs FROM provision_steps WHERE job_id=16")).one() == ('ok', 'historical', None)
        assert conn.execute(text("SELECT context_hash, private_key_enc FROM provision_candidates")).one() == ('context', 'encrypted')
        assert conn.execute(text("SELECT intent_key, recovery_payload_enc FROM provision_cleanup_intents")).one() == ('intent', 'encrypted')
        assert conn.execute(text("PRAGMA foreign_key_check")).all() == []
    command.downgrade(config, "0035_verified_bind_ack")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT status FROM provision_handoffs")).scalar_one() == 'manual_action'
        assert conn.execute(text("SELECT count(*) FROM provision_steps WHERE job_id=16")).scalar_one() == 1
        assert conn.execute(text("PRAGMA foreign_key_check")).all() == []
    engine.dispose()
