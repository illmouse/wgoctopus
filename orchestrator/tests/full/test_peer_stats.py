import asyncio
import threading
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker
from test_probes import setup

from wgoctopus_orch.agent_metrics import PeerStat
from wgoctopus_orch.config import Settings
from wgoctopus_orch.device_stats import (
    mark_node_stats_stale,
    peer_snapshot_is_stale,
    record_peer_scrape,
    stored_peer_stats,
)
from wgoctopus_orch.models import PeerStatsHistory
from wgoctopus_orch.reconciler import Reconciler
from wgoctopus_orch.service import add_peer
from wgoctopus_orch.service_users import ensure_admin


def test_peer_stats_counters_history_retention_and_stale(session, crypto):
    instance, _, _, active_node, _ = setup(session, crypto)
    ensure_admin(session, "root")
    peer = add_peer(session, instance.id, "phone", owner="root", crypto=crypto)
    start = datetime(2026, 1, 1, tzinfo=UTC)

    record_peer_scrape(session, active_node.id, {
        ("wg0", peer.public_key): PeerStat(start.timestamp() - 10, 100, 50, "192.0.2.1:1234")
    }, at=start)
    session.flush()
    first = stored_peer_stats(session, peer.id, start)
    # first scrape has no baseline to compare, so online is unknown (False)
    assert (first["rx_total"], first["tx_total"], first["online"]) == (100, 50, False)
    assert first["endpoint"] == "192.0.2.1:1234"
    assert session.scalar(select(func.count()).select_from(PeerStatsHistory)) == 1

    record_peer_scrape(session, active_node.id, {
        ("wg0", peer.public_key): PeerStat(start.timestamp() + 50, 130, 70)
    }, at=start + timedelta(minutes=1))
    session.flush()
    second = stored_peer_stats(session, peer.id, start + timedelta(minutes=1))
    assert (second["rx_total"],
            session.scalar(select(func.count()).select_from(PeerStatsHistory))) == (130, 1)
    assert second["online"] is True  # rx/tx increased since the last scrape

    record_peer_scrape(session, active_node.id, {
        ("wg0", peer.public_key): PeerStat(0, 5, 4)
    }, at=start + timedelta(minutes=5))
    session.flush()
    reset = stored_peer_stats(session, peer.id, start + timedelta(minutes=5))
    assert (reset["rx"], reset["tx"], reset["rx_total"], reset["tx_total"]) == (5, 4, 135, 74)
    assert not reset["online"]
    assert session.scalar(select(func.count()).select_from(PeerStatsHistory)) == 2

    old = start - timedelta(days=31)
    session.add(PeerStatsHistory(
        peer_id=peer.id, ts=old, rx_total=1, tx_total=1, online=False
    ))
    session.flush()
    record_peer_scrape(
        session, active_node.id,
        {("wg0", peer.public_key): PeerStat(0, 6, 5)},
        at=start + timedelta(days=31), retention_days=30,
    )
    session.flush()
    assert session.scalar(select(func.count()).select_from(PeerStatsHistory)) == 1
    before = stored_peer_stats(session, peer.id)["rx_total"]
    mark_node_stats_stale(session, active_node.id)
    session.flush()
    stale = stored_peer_stats(session, peer.id)
    assert stale["stale"] and stale["rx_total"] == before
    assert peer_snapshot_is_stale(session, peer.id)


def test_force_refresh_is_batched_rate_limited_and_failure_tolerant(session):
    sessions = sessionmaker(bind=session.get_bind())
    reconciler = Reconciler(sessions, lambda _node: None, Settings())
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    calls = []

    async def scrape(node_id):
        calls.append(node_id)

    reconciler._scrape = scrape

    def run_loop():
        reconciler._loop = loop
        reconciler._loop_thread_id = threading.get_ident()
        loop.call_soon(ready.set)
        loop.run_forever()

    thread = threading.Thread(target=run_loop)
    thread.start()
    ready.wait()
    try:
        assert reconciler.refresh_stats_sync([1, 2], timeout=1)
        assert calls == [1, 2]
        assert not reconciler.refresh_stats_sync([1, 2], timeout=1)
        assert calls == [1, 2]

        async def fail(_node_id):
            raise RuntimeError("scrape failed")

        reconciler._scrape = fail
        assert not reconciler.refresh_stats_sync([3], timeout=1)
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join()
        loop.close()
