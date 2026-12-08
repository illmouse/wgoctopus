from datetime import UTC, datetime
from types import SimpleNamespace

from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from wgoctopus_orch import service
from wgoctopus_orch.config import Settings
from wgoctopus_orch.failover import FailoverEngine
from wgoctopus_orch.models import FailoverProposal


class Rec:
    crypto = None

    def __init__(self):
        self.states = {}

    def status(self):
        return {k: SimpleNamespace(state=v) for k, v in self.states.items()}

    def probe_statuses(self):
        return {}

    def scrapes(self):
        return {k: SimpleNamespace(ok=True, interfaces={"i1": {"up": True}}) for k in self.states}


def test_active_node_down_proposes_standby_without_probe(session, crypto):
    a = service.create_node(session, "a", "192.0.2.1", "root", backend_ip="192.0.2.1", crypto=crypto)
    b = service.create_node(session, "b", "192.0.2.2", "root", backend_ip="192.0.2.2", crypto=crypto)
    hop = service.create_node(session, "h", "198.51.100.9", "root", kind="hop", wan_interface="eth0",
                              hop_ip="198.51.100.9", crypto=crypto)
    inst = service.create_instance(session, "i1", 13538, "10.0.0.1/24", crypto=crypto)
    service.place(session, inst.id, a.id, "active", 1, crypto)
    service.place(session, inst.id, b.id, "standby", 1, crypto)
    service.create_hop_link(session, hop.id, inst.id, crypto)
    session.commit()
    rec, now = Rec(), [1000.0]
    rec.states = {a.id: "UNREACHABLE", b.id: "IN_SYNC", hop.id: "IN_SYNC"}
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    engine = FailoverEngine(factory, rec, Settings(), clock=lambda: now[0])
    engine.evaluate_once()
    with factory() as s:
        assert s.scalar(select(FailoverProposal)) is None  # not down long enough yet
    now[0] += 130
    engine.evaluate_once()
    with factory() as s:
        proposal = s.scalar(select(FailoverProposal))
        assert (proposal.reason, proposal.from_node_id, proposal.to_node_id) == ("node_down", a.id, b.id)
    rec.states[a.id] = "IN_SYNC"  # recovered: the pending proposal is cancelled
    now[0] += 15
    engine.evaluate_once()
    with factory() as s:
        assert s.scalar(select(FailoverProposal)).state == "cancelled"


def test_active_node_down_ignores_cooldown(session, crypto):
    a = service.create_node(session, "a", "192.0.2.1", "root", backend_ip="192.0.2.1", crypto=crypto)
    b = service.create_node(session, "b", "192.0.2.2", "root", backend_ip="192.0.2.2", crypto=crypto)
    hop = service.create_node(session, "h", "198.51.100.9", "root", kind="hop", wan_interface="eth0",
                              hop_ip="198.51.100.9", crypto=crypto)
    inst = service.create_instance(session, "i1", 13538, "10.0.0.1/24", crypto=crypto)
    service.place(session, inst.id, a.id, "active", 1, crypto)
    service.place(session, inst.id, b.id, "standby", 1, crypto)
    service.create_hop_link(session, hop.id, inst.id, crypto)
    session.commit()
    rec, now = Rec(), [1000.0]
    rec.states = {a.id: "UNREACHABLE", b.id: "IN_SYNC", hop.id: "IN_SYNC"}
    factory = sessionmaker(bind=session.get_bind(), expire_on_commit=False)
    engine = FailoverEngine(factory, rec, Settings(), clock=lambda: now[0])
    engine.evaluate_once()
    now[0] += 130
    with factory() as s:
        # a recent executed failover b -> a leaves the instance inside cooldown
        s.add(FailoverProposal(instance_id=inst.id, hop_id=hop.id, from_node_id=b.id, to_node_id=a.id, state="executed",
                               mode_at_creation="confirm", reason="node_down",
                               created_at=datetime.fromtimestamp(now[0] - 5, tz=UTC),
                               expires_at=datetime.fromtimestamp(now[0] + 900, tz=UTC),
                               decided_at=datetime.fromtimestamp(now[0] - 5, tz=UTC)))
        s.commit()
    engine.evaluate_once()
    with factory() as s:
        assert s.scalar(select(FailoverProposal).where(FailoverProposal.state == "pending")) is not None
