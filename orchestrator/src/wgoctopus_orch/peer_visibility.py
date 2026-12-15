from sqlalchemy import and_, or_, select

from .models import Peer, Probe, User


def ordinary_peer():
    return and_(
        ~select(User.id).where(User.id == Peer.user_id, User.username == "system").exists(),
        ~select(Probe.id).where(Probe.peer_id == Peer.id).exists(),
        or_(Peer.owner.is_(None), Peer.owner != "__probe__"),
    )
