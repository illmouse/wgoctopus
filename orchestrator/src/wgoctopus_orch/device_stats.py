from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, update

from .models import Instance, Peer, PeerStats, PeerStatsHistory, Placement, now_utc

SNAPSHOT_MAX_AGE_SECONDS = 15
HISTORY_INTERVAL = timedelta(minutes=5)


def device_stats(scrapes, instance_name, public_key, now):
    """Return the freshest cached handshake for a peer across all nodes."""
    latest = None
    for scrape in (scrapes or {}).values():
        for (interface, key), stat in (scrape.peers or {}).items():
            if interface != instance_name or key != public_key or not stat.handshake_ts:
                continue
            if latest is None or stat.handshake_ts > latest.handshake_ts:
                latest = stat
    if latest is None:
        return {"latest_handshake_at": None, "rx": 0, "tx": 0, "active": False}
    stamp = datetime.fromtimestamp(latest.handshake_ts, UTC)
    current = now.timestamp() if isinstance(now, datetime) else now
    age = current - latest.handshake_ts
    return {"latest_handshake_at": stamp, "rx": latest.rx, "tx": latest.tx, "active": age <= 180}


def _aware(value):
    return value.replace(tzinfo=UTC) if value and value.tzinfo is None else value


def stored_peer_stats(session, peer_id, now=None):
    now = now or now_utc()
    row = session.get(PeerStats, peer_id)
    if row is None:
        return {
            "latest_handshake_at": None, "endpoint": None, "online": False,
            "active": False, "rx": 0, "tx": 0, "rx_total": 0, "tx_total": 0,
            "updated_at": None, "stale": True,
        }
    updated_at = _aware(row.updated_at)
    stale = row.stale or (now - updated_at).total_seconds() > SNAPSHOT_MAX_AGE_SECONDS
    return {
        "latest_handshake_at": row.latest_handshake, "endpoint": row.endpoint,
        "online": row.online, "active": row.online, "rx": row.rx_bytes,
        "tx": row.tx_bytes, "rx_total": row.rx_total, "tx_total": row.tx_total,
        "updated_at": row.updated_at, "stale": stale,
    }


def peer_snapshot_is_stale(session, peer_id, now=None):
    return stored_peer_stats(session, peer_id, now)["stale"]


def _active_peer_ids(node_id):
    return select(Peer.id).where(Peer.instance_id.in_(
        select(Placement.instance_id).where(
            Placement.node_id == node_id, Placement.role == "active"
        )
    ))


def record_peer_scrape(session, node_id, peers, *, at=None, retention_days=30):
    """Persist current counters from each instance's active placement only."""
    at = at or now_utc()
    session.execute(update(PeerStats).where(
        PeerStats.peer_id.in_(_active_peer_ids(node_id))
    ).values(stale=True))
    for (interface, public_key), stat in peers.items():
        instance = session.scalar(select(Instance).where(Instance.name == interface))
        if instance is None:
            continue
        active_node_id = session.scalar(
            select(Placement.node_id)
            .where(Placement.instance_id == instance.id, Placement.role == "active")
            .order_by(Placement.weight.desc(), Placement.node_id)
            .limit(1)
        )
        if active_node_id != node_id:
            continue
        peer = session.scalar(select(Peer).where(
            Peer.instance_id == instance.id, Peer.public_key == public_key
        ))
        if peer is None:
            continue
        rx, tx = max(0, stat.rx), max(0, stat.tx)
        row = session.get(PeerStats, peer.id)
        recent_traffic = False
        if row is None:
            row = PeerStats(peer_id=peer.id, rx_bytes=rx, tx_bytes=tx,
                            rx_total=rx, tx_total=tx, updated_at=at)
            session.add(row)
        else:
            recent_traffic = rx > row.rx_bytes or tx > row.tx_bytes
            row.rx_total += rx if rx < row.rx_bytes else rx - row.rx_bytes
            row.tx_total += tx if tx < row.tx_bytes else tx - row.tx_bytes
            row.rx_bytes, row.tx_bytes = rx, tx
            row.updated_at = at
        handshake = datetime.fromtimestamp(stat.handshake_ts, UTC) if stat.handshake_ts > 0 else None
        row.latest_handshake = handshake
        row.endpoint = stat.endpoint
        # Online reflects recent traffic (rx/tx increased since the last scrape),
        # not handshake recency: a client still exchanging data is active even
        # without a fresh handshake, and a recent handshake alone does not mean
        # the client is still connected. A counter reset (daemon restart) reads
        # as a decrease, so it is correctly reported as offline.
        row.online = recent_traffic
        row.stale = False
        last_history = session.scalar(
            select(PeerStatsHistory.ts)
            .where(PeerStatsHistory.peer_id == peer.id)
            .order_by(PeerStatsHistory.ts.desc())
            .limit(1)
        )
        if last_history is None or at - _aware(last_history) >= HISTORY_INTERVAL:
            session.add(PeerStatsHistory(
                peer_id=peer.id, ts=at, rx_total=row.rx_total,
                tx_total=row.tx_total, online=row.online,
            ))
    if retention_days >= 0:
        session.execute(delete(PeerStatsHistory).where(
            PeerStatsHistory.ts < at - timedelta(days=retention_days)
        ))


def mark_node_stats_stale(session, node_id):
    session.execute(update(PeerStats).where(
        PeerStats.peer_id.in_(_active_peer_ids(node_id))
    ).values(stale=True))


def format_bytes(value):
    amount = float(value or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(amount) < 1024 or unit == "TiB":
            return f"{int(amount)} {unit}" if unit == "B" else f"{amount:.1f} {unit}"
        amount /= 1024


def handshake_age(value, now=None):
    if value is None:
        return "—"
    now = _aware(now or now_utc())
    age = max(0, int((now - _aware(value)).total_seconds()))
    if age < 60:
        return f"{age}s"
    if age < 3600:
        return f"{age // 60}m"
    if age < 86400:
        return f"{age // 3600}h"
    return f"{age // 86400}d"
