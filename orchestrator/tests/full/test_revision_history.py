import asyncio
import json

from sqlalchemy import select
from test_probes import setup

from wgoctopus_orch.models import Event, NodeRevision, NodeRevisionHistory, Placement
from wgoctopus_orch.push import PushStatus, push_node
from wgoctopus_orch.renderer import render_node_state
from wgoctopus_orch.revision_history import (
    current_state,
    restore_revision,
    state_diff,
)
from wgoctopus_orch.service import bump_revision, place, switch_active


def test_encrypted_history_retention_pinned_publish_and_restore(
    session, crypto, monkeypatch
):
    monkeypatch.setenv("WGOCTOPUS_REVISION_HISTORY_KEEP", "3")
    instance, _, _, node, _ = setup(session, crypto)
    pointer = session.get(NodeRevision, node.id)

    instance.listen_port = 51821
    assert bump_revision(session, node.id, crypto, actor="alice")
    first_revision = pointer.desired_revision
    first_state = render_node_state(session, node.id, crypto)
    first_entry = session.scalar(select(NodeRevisionHistory).where(
        NodeRevisionHistory.node_id == node.id,
        NodeRevisionHistory.revision == first_revision,
    ))
    assert first_entry.reason == "publish" and first_entry.actor == "alice"
    assert first_state["interfaces"][0]["private_key"] not in first_entry.encrypted_state
    assert json.loads(str(crypto.decrypt(first_entry.encrypted_state))) == first_state

    instance.listen_port = 51822
    assert bump_revision(session, node.id, crypto)
    second_revision = pointer.desired_revision
    instance.listen_port = 51823
    assert bump_revision(session, node.id, crypto)
    instance.listen_port = 51824
    assert bump_revision(session, node.id, crypto)
    assert session.scalar(select(NodeRevisionHistory.revision).where(
        NodeRevisionHistory.node_id == node.id,
        NodeRevisionHistory.revision == first_revision,
    )) is None
    assert len(session.scalars(select(NodeRevisionHistory).where(
        NodeRevisionHistory.node_id == node.id
    )).all()) == 3

    node.pinned = True
    instance.listen_port = 51825
    assert not bump_revision(session, node.id, crypto)
    assert pointer.desired_revision == second_revision + 2
    assert session.scalar(select(Event.kind).where(
        Event.kind == "node.revision_blocked_pinned"
    ))

    async def forbidden_transport(_node):
        raise AssertionError("pinned nodes must not be contacted")

    async def check_push():
        return await push_node(
            session, node.id, transport=forbidden_transport, crypto=crypto
        )

    assert asyncio.run(check_push()).status == PushStatus.PINNED

    restored = restore_revision(
        session, node.id, second_revision, crypto, actor="admin", keep=3
    )
    assert restored.revision == pointer.desired_revision
    assert restored.revision > second_revision
    assert restored.reason == "restore" and restored.actor == "admin"
    assert node.pinned
    assert current_state(session, node.id, crypto)["interfaces"][0]["listen_port"] == 51822
    assert session.scalar(select(Event.kind).where(
        Event.kind == "node.revision_restored"
    ))


def test_diff_masks_secret_fields():
    diff = state_diff(
        {"interfaces": [{"private_key": "private-old", "peers": [{"preshared_key": "psk-old"}]}]},
        {"interfaces": [{"private_key": "private-new", "peers": [{"preshared_key": "psk-new"}]}]},
    )
    assert diff == [
        {"path": "$.interfaces[0].peers[0].preshared_key",
         "before": "[REDACTED]", "after": "[REDACTED]"},
        {"path": "$.interfaces[0].private_key",
         "before": "[REDACTED]", "after": "[REDACTED]"},
    ]


def test_failover_cannot_switch_while_a_placement_is_pinned(session, crypto):
    instance, _, _, active, standby = setup(session, crypto)
    place(session, instance.id, standby.id, "standby", crypto=crypto)
    active.pinned = True
    try:
        switch_active(session, instance.id, standby.id, crypto)
    except ValueError as exc:
        assert "pinned" in str(exc)
    else:
        raise AssertionError("switch should be blocked while a placement is pinned")
    assert session.scalar(select(Placement.node_id).where(
        Placement.instance_id == instance.id, Placement.role == "active"
    )) == active.id
