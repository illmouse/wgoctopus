import pytest

from wgoctopus_orch import service


def _setup(session, crypto):
    a = service.create_node(session, "a", "192.0.2.1", "root", backend_ip="192.0.2.1", crypto=crypto)
    b = service.create_node(session, "b", "192.0.2.2", "root", backend_ip="192.0.2.2", crypto=crypto)
    hop = service.create_node(session, "h", "198.51.100.9", "root", kind="hop", wan_interface="eth0",
                              hop_ip="198.51.100.9", crypto=crypto)
    inst = service.create_instance(session, "i1", 13538, "10.0.0.1/24", crypto=crypto)
    service.place(session, inst.id, a.id, "active", 1, crypto)
    service.create_hop_link(session, hop.id, inst.id, crypto)
    return a, b, hop, inst


def test_probe_runner_cannot_host_the_instance(session, crypto):
    a, b, hop, inst = _setup(session, crypto)
    with pytest.raises(ValueError, match="test itself"):
        service.create_probe(session, hop.id, inst.id, a.id, crypto=crypto)
    service.create_probe(session, hop.id, inst.id, b.id, crypto=crypto)
    with pytest.raises(ValueError, match="runs a probe"):
        service.place(session, inst.id, b.id, "standby", 1, crypto)
