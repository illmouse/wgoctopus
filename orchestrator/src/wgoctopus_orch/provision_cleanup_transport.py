"""Database-backed transport for the guarded bootstrap retirement protocol."""
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

from sqlalchemy import select

from .models import Node, ProvisionCleanupIntent, ProvisionHandoff, ProvisionJob
from .provision_bootstrap_cleanup import CleanupRefused
from .provision_cleanup_intent import (
    FreshManagementProof,
    _recovery_plan,
    _snapshot,
    load_cleanup_recovery,
    record_cleanup_intent,
)
from .provision_cleanup_remote import SshCleanupClient


@dataclass(frozen=True)
class Snapshot:
    content: bytes = field(repr=False)
    bootstrap_key: str = field(repr=False)
    management_key: str = field(repr=False)
    context: dict


class CleanupTransport:
    def __init__(self, factory, crypto, settings, executor, job_id):
        self.factory, self.crypto, self.settings = factory, crypto, settings
        self.executor, self.job_id = executor, job_id
        self.client = None
        self.node_id = None
        self.plan = None
        self.verified_snapshot = None

    @asynccontextmanager
    async def locked(self, node_id):
        # The running job is the durable per-node claim; create_job serializes
        # creation and run_job atomically claims a queued job.
        with self.factory.begin() as session:
            if session.bind.dialect.name == 'sqlite':
                session.connection().exec_driver_sql('BEGIN IMMEDIATE')
            node = session.scalar(select(Node).where(Node.id == node_id).with_for_update())
            job = session.get(ProvisionJob, self.job_id)
            others = session.scalar(select(ProvisionJob.id).where(
                ProvisionJob.node_id == node_id, ProvisionJob.id != self.job_id,
                ProvisionJob.state == 'running').limit(1))
            if node is None or job is None or job.node_id != node_id or job.state != 'running' or others:
                raise CleanupRefused('cleanup job does not hold the node claim')
        self.node_id = node_id
        self.client = SshCleanupClient(self.executor)
        yield self

    async def prepare(self):
        with self.factory() as session:
            intent = session.get(ProvisionCleanupIntent, self.node_id)
            intent_key = intent.intent_key if intent else None
            node = session.get(Node, self.node_id)
            handoff = session.get(ProvisionHandoff, self.node_id)
            if not node or not handoff or handoff.bootstrap_user != 'root':
                raise CleanupRefused('unsupported bootstrap handoff')
            if handoff.status == 'manual_action':
                raise CleanupRefused(
                    'bootstrap key ownership is unproven; key retained; reconcile access manually before retirement'
                )
            username, bootstrap, management = node.ssh_user, handoff.bootstrap_public_key, node.ssh_public_key
        if intent_key:
            self.plan = load_cleanup_recovery(self.factory, self.crypto, self.node_id, intent_key)
            return Snapshot(self.plan.preimage, self.plan.bootstrap_key, self.plan.management_key, self.plan.context)
        read = await self.client.read_preimage(username)
        context = {key: read.context[key] for key in ('account', 'management_user', 'policy')}
        return Snapshot(read.preimage, bootstrap, management, context)

    async def record_intent(self, snapshot, pre, post):
        if self.plan is None:
            with self.factory.begin() as session:
                if session.bind.dialect.name == 'sqlite':
                    session.connection().exec_driver_sql('BEGIN IMMEDIATE')
                _, _, before, _, fingerprint = _snapshot(session, self.crypto, self.node_id, snapshot.content)
            await self.executor.verify_management(before, self.settings)
            proof = FreshManagementProof(self.node_id, before.ssh_host, before.ssh_port, before.ssh_user, fingerprint)
            intent_key = str(uuid.uuid4())
            record_cleanup_intent(self.factory, self.crypto, self.node_id, intent_key, snapshot.content,
                                  proof, context=snapshot.context, expected_snapshot=before)
            self.plan = load_cleanup_recovery(self.factory, self.crypto, self.node_id, intent_key)
        if (self.plan.pre, self.plan.post) != (pre, post):
            raise CleanupRefused('cleanup image changed')
        return self.plan.intent_id

    async def recheck(self, snapshot, intent):
        if load_cleanup_recovery(self.factory, self.crypto, self.node_id, intent) != self.plan:
            raise CleanupRefused('cleanup intent changed')

    async def apply(self, snapshot, intent, pre, postimage, post):
        status = await self.client.status(self.plan)
        if status not in {'unprepared', 'preimage', 'postimage'}:
            raise CleanupRefused('unknown cleanup status')
        if status == 'unprepared':
            try:
                await self.client.prepare(self.plan)
            except Exception:
                # A lost prepare response is safe to reconcile only through
                # the journal bound to this intent. Never guess from the file.
                if await self.client.status(self.plan) != 'preimage':
                    raise
        if status == 'postimage':
            await self.client.confirm(self.plan)
            return
        try:
            await self.client.apply(self.plan)
        except Exception:
            if await self.client.status(self.plan) != 'postimage':
                raise
            # Confirm durability, not merely visibility. Do not retry again
            # if this confirmation itself fails.
            await self.client.confirm(self.plan)

    async def verify_management(self, snapshot):
        with self.factory.begin() as session:
            if session.bind.dialect.name == 'sqlite':
                session.connection().exec_driver_sql('BEGIN IMMEDIATE')
            _, _, before, _, _ = _snapshot(session, self.crypto, self.node_id, snapshot.content)
        await self.executor.verify_management(before, self.settings)
        self.verified_snapshot = before

    async def completed(self, snapshot, intent, post):
        with self.factory.begin() as session:
            if session.bind.dialect.name == 'sqlite':
                session.connection().exec_driver_sql('BEGIN IMMEDIATE')
            row = session.scalar(select(ProvisionCleanupIntent).where(
                ProvisionCleanupIntent.node_id == self.node_id).with_for_update())
            if row is None or row.intent_key != intent or row.postimage_digest != post:
                raise CleanupRefused('cleanup intent changed before completion')
            _, _, current, _, _ = _snapshot(session, self.crypto, self.node_id, snapshot.content)
            if current != self.verified_snapshot:
                raise CleanupRefused('management identity changed after verification')
            payload = self.crypto.decrypt(row.recovery_payload_enc)
            if _recovery_plan(session, self.crypto, row, payload) != self.plan:
                raise CleanupRefused('cleanup context changed before completion')
            handoff = session.scalar(select(ProvisionHandoff).where(
                ProvisionHandoff.node_id == self.node_id).with_for_update())
            handoff.status = 'completed'
