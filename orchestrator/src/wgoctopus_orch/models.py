"""Relational desired and observed state models."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, synonym
from sqlalchemy.types import JSON


def now_utc() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class Instance(Base):
    __tablename__ = "instances"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(15), unique=True, nullable=False)
    listen_port: Mapped[int] = mapped_column(Integer, unique=True, nullable=False)
    address: Mapped[str] = mapped_column(String, nullable=False)
    private_key_enc: Mapped[str] = mapped_column(Text, nullable=False)
    public_key: Mapped[str] = mapped_column(String(44), nullable=False)
    obfuscation: Mapped[dict] = mapped_column(JSON, nullable=False)
    client_defaults: Mapped[dict | None] = mapped_column(JSON)
    awg_version: Mapped[str] = mapped_column(String(3), default="3.1", nullable=False)
    mtu: Mapped[int | None] = mapped_column(Integer)
    egress_interface: Mapped[str | None] = mapped_column(String(15))
    snat_ip: Mapped[str | None] = mapped_column(String)
    endpoint_host: Mapped[str | None] = mapped_column(String)
    client_dns: Mapped[str | None] = mapped_column(String)
    client_keepalive: Mapped[int | None] = mapped_column(Integer)
    client_allowed_ips: Mapped[str | None] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)


class Node(Base):
    __tablename__ = "nodes"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String, default="awg", nullable=False)
    wan_interface: Mapped[str | None] = mapped_column(String(15))
    hop_ip: Mapped[str | None] = mapped_column(String)
    backend_ip: Mapped[str | None] = mapped_column(String)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    ssh_host: Mapped[str] = mapped_column(String, nullable=False)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22, nullable=False)
    ssh_user: Mapped[str] = mapped_column(String, nullable=False)
    mgmt_mode: Mapped[str] = mapped_column(String, nullable=False)
    agent_port: Mapped[int] = mapped_column(Integer, default=18080, nullable=False)
    agent_token_enc: Mapped[str] = mapped_column(Text, nullable=False)
    ssh_private_key_enc: Mapped[str | None] = mapped_column(Text)
    ssh_public_key: Mapped[str | None] = mapped_column(Text)
    ssh_password_enc: Mapped[str | None] = mapped_column(Text)
    # Stored key used to log in to this node (see ssh_keys.resolve_client_key).
    ssh_key_id: Mapped[int | None] = mapped_column(ForeignKey("ssh_keys.id", ondelete="RESTRICT"), index=True)
    # Last time the per-node management key was rotated (see key_rotation.rotate_node_ssh_key).
    ssh_key_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    pull_public_key: Mapped[str | None] = mapped_column(Text)
    protected: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0", nullable=False)
    provision_options: Mapped[dict | None] = mapped_column(JSON)
    egress_interface: Mapped[str | None] = mapped_column(String(15))
    snat_ip: Mapped[str | None] = mapped_column(String)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    pinned: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    agent_version: Mapped[str | None] = mapped_column(String(128))
    agent_image_id: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    addresses: Mapped[list["NodeAddress"]] = relationship(cascade="all, delete-orphan", passive_deletes=True, order_by="NodeAddress.id")

class NodeIdentity(Base):
    __tablename__ = "node_identities"
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True)
    trusted_host: Mapped[str | None] = mapped_column(String)
    trusted_port: Mapped[int | None] = mapped_column(Integer)
    trusted_key: Mapped[str | None] = mapped_column(Text)
    observed_host: Mapped[str | None] = mapped_column(String)
    observed_port: Mapped[int | None] = mapped_column(Integer)
    observed_key: Mapped[str | None] = mapped_column(Text)
    revision: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)


class ProvisionHandoff(Base):
    __tablename__ = "provision_handoffs"
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True)
    bootstrap_user: Mapped[str] = mapped_column(String, nullable=False)
    bootstrap_public_key: Mapped[str | None] = mapped_column(Text)
    bootstrap_auth_method: Mapped[str] = mapped_column(String, default="unknown", server_default="unknown", nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    original_host: Mapped[str | None] = mapped_column(String)
    original_port: Mapped[int | None] = mapped_column(Integer)
    harden_opt_in: Mapped[bool | None] = mapped_column(Boolean)
    management_user: Mapped[str | None] = mapped_column(String)


class ProvisionCleanupIntent(Base):
    __tablename__ = "provision_cleanup_intents"
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True)
    intent_key: Mapped[str] = mapped_column(String, nullable=False)
    original_host: Mapped[str] = mapped_column(String, nullable=False)
    original_port: Mapped[int] = mapped_column(Integer, nullable=False)
    bootstrap_user: Mapped[str] = mapped_column(String, nullable=False)
    bootstrap_fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    management_user: Mapped[str] = mapped_column(String, nullable=False)
    management_fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    preimage_digest: Mapped[str] = mapped_column(String, nullable=False)
    postimage_digest: Mapped[str] = mapped_column(String, nullable=False)
    recovery_payload_enc: Mapped[str | None] = mapped_column(Text)


class ProvisionCandidate(Base):
    __tablename__ = "provision_candidates"
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True)
    bootstrap_auth_policy: Mapped[str] = mapped_column(String, nullable=False, default="mixed", server_default="mixed")
    bootstrap_public_key: Mapped[str | None] = mapped_column(Text)
    context_hash: Mapped[str] = mapped_column(String, nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    private_key_enc: Mapped[str] = mapped_column(Text, nullable=False)


class NodeAddress(Base):
    """An IP address registered on a node (manual or discovered); egress snat_ip must be one of them when any exist."""
    __tablename__ = "node_addresses"
    __table_args__ = (UniqueConstraint("node_id", "address"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False, index=True)
    address: Mapped[str] = mapped_column(String, nullable=False)
    prefix_len: Mapped[int | None] = mapped_column(Integer)
    interface: Mapped[str | None] = mapped_column(String)
    mode: Mapped[str] = mapped_column(String, default="static", server_default="static", nullable=False)
    gateway: Mapped[str | None] = mapped_column(String)
    source: Mapped[str] = mapped_column(String, default="manual", server_default="manual", nullable=False)
    state: Mapped[str] = mapped_column(String, default="unknown", server_default="unknown", nullable=False)
    note: Mapped[str | None] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)


class HopLink(Base):
    __tablename__ = "hop_links"
    __table_args__ = (UniqueConstraint("hop_id", "instance_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    hop_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    instance_id: Mapped[int] = mapped_column(ForeignKey("instances.id", ondelete="CASCADE"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)


class Probe(Base):
    __tablename__ = "probes"
    __table_args__ = (UniqueConstraint("hop_id", "instance_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    hop_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    instance_id: Mapped[int] = mapped_column(ForeignKey("instances.id", ondelete="CASCADE"), nullable=False)
    runner_node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    peer_id: Mapped[int] = mapped_column(ForeignKey("peers.id", ondelete="CASCADE"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)


class Placement(Base):
    __tablename__ = "placements"
    __table_args__ = (UniqueConstraint("instance_id", "node_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    instance_id: Mapped[int] = mapped_column(ForeignKey("instances.id", ondelete="CASCADE"), nullable=False)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    role: Mapped[str] = mapped_column(String, nullable=False)
    bind_ip: Mapped[str | None] = mapped_column(String)
    bind_ack_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default="false")
    weight: Mapped[int] = mapped_column(Integer, default=1, nullable=False)


class Peer(Base):
    __tablename__ = "peers"
    __table_args__ = (UniqueConstraint("instance_id", "allowed_ip"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    instance_id: Mapped[int] = mapped_column(ForeignKey("instances.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    public_key: Mapped[str] = mapped_column(String(44), nullable=False)
    private_key_enc: Mapped[str | None] = mapped_column(Text)
    preshared_key_enc: Mapped[str | None] = mapped_column(Text)
    allowed_ip: Mapped[str] = mapped_column(String, nullable=False)
    client_overrides: Mapped[dict | None] = mapped_column(JSON)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    owner: Mapped[str | None] = mapped_column(String)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, onupdate=now_utc, nullable=False)


class PeerStats(Base):
    __tablename__ = "peer_stats"
    peer_id: Mapped[int] = mapped_column(
        ForeignKey("peers.id", ondelete="CASCADE"), primary_key=True
    )
    latest_handshake: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    endpoint: Mapped[str | None] = mapped_column(String)
    online: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    rx_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    tx_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    rx_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    tx_total: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    stale: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class PeerStatsHistory(Base):
    __tablename__ = "peer_stats_history"
    __table_args__ = (
        UniqueConstraint("peer_id", "ts"),
        Index("ix_peer_stats_history_ts", "ts"),
        Index("ix_peer_stats_history_peer_ts", "peer_id", "ts"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    peer_id: Mapped[int] = mapped_column(
        ForeignKey("peers.id", ondelete="CASCADE"), nullable=False
    )
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    rx_total: Mapped[int] = mapped_column(BigInteger, nullable=False)
    tx_total: Mapped[int] = mapped_column(BigInteger, nullable=False)
    online: Mapped[bool] = mapped_column(Boolean, nullable=False)


class NodeRevision(Base):
    __tablename__ = "node_revisions"
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True)
    desired_revision: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    desired_checksum: Mapped[str | None] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)


class NodeRevisionHistory(Base):
    __tablename__ = "node_revision_history"
    __table_args__ = (
        UniqueConstraint("node_id", "revision", name="uq_node_revision_history_node_revision"),
        Index("ix_node_revision_history_node_created", "node_id", "created_at"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    actor: Mapped[str] = mapped_column(String(128), default="system", nullable=False)
    reason: Mapped[str] = mapped_column(String(32), default="publish", nullable=False)
    encrypted_state: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[list[dict]] = mapped_column(JSON, default=list, nullable=False)


class NodeObserved(Base):
    __tablename__ = "node_observed"
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), primary_key=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    applied_revision: Mapped[int | None] = mapped_column(Integer)
    applied_checksum: Mapped[str | None] = mapped_column(String(64))
    quarantine_node_revision: Mapped[int | None] = mapped_column(BigInteger)
    bind_ack_revision: Mapped[int | None] = mapped_column(Integer)
    bind_ack_history_id: Mapped[int | None] = mapped_column(ForeignKey("node_revision_history.id", ondelete="SET NULL"))
    bind_ack_history_checksum: Mapped[str | None] = mapped_column(String(64))
    bind_ack_agent_checksum: Mapped[str | None] = mapped_column(String(64))
    bind_ack_map: Mapped[dict | None] = mapped_column(JSON)
    healthy: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
    state: Mapped[str | None] = mapped_column(String)
    state_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_connectivity_event: Mapped[str | None] = mapped_column(String)
    raw: Mapped[dict | None] = mapped_column(JSON)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_ts_id", "ts", "id"),
        {"sqlite_autoincrement": True},
    )
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    subject: Mapped[str] = mapped_column(String, nullable=False)
    data: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class EventSummary(Base):
    """Totals folded from pruned events so counters stay monotonic."""

    __tablename__ = "event_summary"
    kind: Mapped[str] = mapped_column(String, primary_key=True)
    pruned_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_ts: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AlertState(Base):
    __tablename__ = "alert_state"
    key: Mapped[str] = mapped_column(String, primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String, primary_key=True)
    value: Mapped[Any] = mapped_column(JSON, nullable=False)
    encrypted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    source: Mapped[str] = mapped_column(String, default="db", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    updated_by: Mapped[str | None] = mapped_column(String)


class ApiToken(Base):
    """Named API token: only the SHA-256 hex of the secret is stored (never the plaintext)."""
    __tablename__ = "api_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    prefix: Mapped[str] = mapped_column(String(8), nullable=False)  # display only, never used for lookup
    scope: Mapped[str | None] = mapped_column(String, default="full")  # reserved; not enforced
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    created_by: Mapped[str] = mapped_column(String, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SshKey(Base):
    """A management SSH key kept in the database; the private key and passphrase are encrypted."""
    __tablename__ = "ssh_keys"
    __table_args__ = ({"sqlite_autoincrement": True},)  # ids are never reused, so an id identifies key material
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    private_key: Mapped[str] = mapped_column(Text, nullable=False)  # encrypted
    passphrase: Mapped[str | None] = mapped_column(Text)  # encrypted
    fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    source: Mapped[str] = mapped_column(String, nullable=False)  # generated | imported
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    created_by: Mapped[str] = mapped_column(String, nullable=False)


class SettingHistory(Base):
    __tablename__ = "settings_history"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    key: Mapped[str] = mapped_column(String, nullable=False, index=True)
    old_value: Mapped[Any | None] = mapped_column(JSON)
    new_value: Mapped[Any | None] = mapped_column(JSON)
    changed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    source: Mapped[str] = mapped_column(String, default="db", nullable=False)
    actor: Mapped[str | None] = mapped_column(String)


class FailoverProposal(Base):
    __tablename__ = "failover_proposals"
    id: Mapped[int] = mapped_column(primary_key=True)
    instance_id: Mapped[int] = mapped_column(ForeignKey("instances.id", ondelete="CASCADE"), nullable=False)
    hop_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    from_node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    to_node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    state: Mapped[str] = mapped_column(String, nullable=False)
    mode_at_creation: Mapped[str] = mapped_column(String, nullable=False)
    reason: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by: Mapped[str | None] = mapped_column(String)
    error: Mapped[str | None] = mapped_column(Text)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("role IN ('admin','operator','viewer','user')"),
                      CheckConstraint("status IN ('enabled','disabled')"),
                      CheckConstraint("source IN ('local','oidc')"),
                      CheckConstraint("config_limit >= -1"))
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    tg_id: Mapped[int | None] = mapped_column(Integer, unique=True)
    tg_username: Mapped[str | None] = mapped_column(String(64))
    role: Mapped[str] = mapped_column(String, default="user", nullable=False)
    source: Mapped[str] = mapped_column(String, default="local", nullable=False)
    subject: Mapped[str | None] = mapped_column(Text)
    password_hash: Mapped[str | None] = mapped_column(Text)
    web_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0", nullable=False)
    enabled = synonym("web_enabled")
    config_limit: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    status: Mapped[str] = mapped_column(String, default="enabled", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    language: Mapped[str | None] = mapped_column(String(8))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    @property
    def disabled_at(self):
        return None

    @property
    def disabled_by(self):
        return None


class UserInstanceAccess(Base):
    __tablename__ = "user_instance_access"
    __table_args__ = (
        UniqueConstraint("user_id", "instance_id"),
        CheckConstraint("device_limit IS NULL OR device_limit >= -1"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    instance_id: Mapped[int] = mapped_column(ForeignKey("instances.id", ondelete="CASCADE"), nullable=False)
    device_limit: Mapped[int | None] = mapped_column(Integer)


BotUser = User
WebAccount = User


class UserRequest(Base):
    __tablename__ = "user_requests"
    __table_args__ = (CheckConstraint("type IN ('access','limit')"), CheckConstraint("status IN ('pending','approved','declined')"),
                      Index("uq_pending_limit_request", "tg_id", "instance_id", unique=True,
                            sqlite_where=text("type = 'limit' AND status = 'pending' AND instance_id IS NOT NULL"),
                            postgresql_where=text("type = 'limit' AND status = 'pending' AND instance_id IS NOT NULL")))
    id: Mapped[int] = mapped_column(primary_key=True)
    type: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, default="pending", nullable=False)
    tg_id: Mapped[int] = mapped_column(Integer, nullable=False)
    username: Mapped[str | None] = mapped_column(String(64))
    first_name: Mapped[str | None] = mapped_column(String)
    last_name: Mapped[str | None] = mapped_column(String)
    instance_id: Mapped[int | None] = mapped_column(ForeignKey("instances.id", ondelete="SET NULL"))
    instance_name: Mapped[str | None] = mapped_column(String)
    requested_limit: Mapped[int | None] = mapped_column(Integer)
    previous_limit: Mapped[int | None] = mapped_column(Integer)
    admin_id: Mapped[int | None] = mapped_column(Integer)
    admin_username: Mapped[str | None] = mapped_column(String(64))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    notification_refs: Mapped[list] = mapped_column(JSON, default=list, nullable=False)


class TelegramNotification(Base):
    __tablename__ = "telegram_notifications"
    __table_args__ = (
        UniqueConstraint("request_id", name="uq_telegram_notifications_request"),
        CheckConstraint("status IN ('pending','sending','sent','failed')"),
        CheckConstraint("attempts >= 0"),
    )
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("user_requests.id", ondelete="CASCADE"), nullable=False)
    tg_id: Mapped[int] = mapped_column(Integer, nullable=False)
    username: Mapped[str | None] = mapped_column(String(64))
    language: Mapped[str | None] = mapped_column(String(8))
    kind: Mapped[str] = mapped_column(String, default="access_approved", nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String, default="pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AdminUsernameHistory(Base):
    __tablename__ = "admin_username_history"
    username: Mapped[str] = mapped_column(String(64), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)


class BootstrapManaged(Base):
    __tablename__ = "bootstrap_managed"
    __table_args__ = (UniqueConstraint("kind", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)


class ProvisionJob(Base):
    __tablename__ = "provision_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("nodes.id", ondelete="CASCADE"), nullable=False)
    state: Mapped[str] = mapped_column(String, nullable=False)
    options: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AgentImage(Base):
    __tablename__ = "agent_images"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    filename: Mapped[str] = mapped_column(String(80), nullable=False)
    image_ref: Mapped[str] = mapped_column(String(512), nullable=False)
    expected_image_id: Mapped[str] = mapped_column(String(80), nullable=False)
    version: Mapped[str] = mapped_column(String(128), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)


class ProvisionStep(Base):
    __tablename__ = "provision_steps"
    __table_args__ = (UniqueConstraint("job_id", "seq"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("provision_jobs.id", ondelete="CASCADE"), nullable=False)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    state: Mapped[str] = mapped_column(String, nullable=False)
    log: Mapped[str] = mapped_column(Text, default="", nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class WebSession(Base):
    __tablename__ = "web_sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    account_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    csrf_token: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ip: Mapped[str | None] = mapped_column(String)


class CryptoKey(Base):
    """Wrapped data-encryption key (envelope encryption); one active row."""

    __tablename__ = "crypto_keys"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    wrapped_dek: Mapped[str] = mapped_column(Text, nullable=False)
    canary: Mapped[str] = mapped_column(Text, nullable=False)
    kek_fingerprint: Mapped[str] = mapped_column(String(16), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)


class CoordinatorResource(Base):
    __tablename__ = "coordinator_resources"

    resource_id: Mapped[str] = mapped_column(String, primary_key=True)
    next_sequence: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class CoordinatorTicket(Base):
    __tablename__ = "coordinator_tickets"
    __table_args__ = (
        UniqueConstraint("operation_id", name="uq_coordinator_operation"),
        UniqueConstraint("attempt_id", name="uq_coordinator_attempt"),
        UniqueConstraint("resource_id", "sequence", name="uq_coordinator_sequence"),
        CheckConstraint("state IN ('waiting', 'active', 'cancelled', 'released')",
                        name="ck_coordinator_ticket_state"),
        Index("uq_coordinator_active", "resource_id", unique=True,
              sqlite_where=text("state = 'active'")),
        Index("ix_coordinator_queue", "resource_id", "state", "sequence"),
    )

    ticket_id: Mapped[str] = mapped_column(String, primary_key=True)
    resource_id: Mapped[str] = mapped_column(ForeignKey("coordinator_resources.resource_id"), nullable=False)
    operation_id: Mapped[str] = mapped_column(String, nullable=False)
    attempt_id: Mapped[str] = mapped_column(String, nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String, nullable=False)


class Operation(Base):
    """Durable local execution attempt, independent of domain object lifetime."""

    __tablename__ = "operations"
    __table_args__ = (
        CheckConstraint(
            "state IN ('queued', 'running', 'cancelling', 'succeeded', "
            "'failed', 'cancelled', 'interrupted')",
            name="ck_operation_state",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    attempt_id: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    previous_state: Mapped[str | None] = mapped_column(String(16))
    result: Mapped[Any | None] = mapped_column(JSON)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
