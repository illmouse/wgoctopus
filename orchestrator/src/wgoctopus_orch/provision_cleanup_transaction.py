"""Coordinate a retirement through an explicitly supplied transaction transport.

This service is not connected to the provisioning runner. The transport must
serialize the node across processes, bind the original handoff and sshd policy,
and retain its recovery connection until the context manager exits.
"""

import asyncio
from hashlib import sha256

from .provision_bootstrap_cleanup import CleanupRefused, plan_key_removal


class ManualRecoveryRequired(CleanupRefused):
    """The remote state may need operator intervention."""


async def retire_bootstrap_key(transport, node_id, *, harden):
    """Run the guarded protocol; transport implements durable state and I/O.

    prepare() returns the original handoff context and validated file bytes.
    record_intent() verifies fresh management access, binds that context and
    commits both digests. recheck() verifies the binding immediately before
    apply. apply/rollback use a durable remote journal and compare digests.
    completed() commits completion only for the same intent and context.
    """
    if harden is not True:
        return 'skipped'
    async with transport.locked(node_id) as transaction:
        snapshot = await transaction.prepare()
        postimage, _ = plan_key_removal(
            snapshot.content, snapshot.bootstrap_key, snapshot.management_key
        )
        pre = sha256(snapshot.content).hexdigest()
        post = sha256(postimage).hexdigest()
        intent = await transaction.record_intent(snapshot, pre, post)
        await transaction.recheck(snapshot, intent)
        try:
            await transaction.apply(snapshot, intent, pre, postimage, post)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            raise ManualRecoveryRequired(
                'apply outcome unknown; preserve intent and journal for recovery'
            ) from exc
        try:
            await transaction.verify_management(snapshot)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            raise ManualRecoveryRequired('management verification failed after apply; preserve intent and journal for recovery') from exc
        await transaction.completed(snapshot, intent, post)
        return 'completed'
