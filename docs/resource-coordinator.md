# Resource coordinator contract

The coordinator handles admission, not task lifecycle. `resource_id`,
`operation_id`, `attempt_id` and `ticket_id` are immutable opaque strings. A
retry uses a new operation, attempt and ticket. One attempt uses one resource.
Terminal rows must be retained until safe GC is implemented separately. FIFO
is the order of committed enqueues serialized per resource.

Start a fresh session with `begin(session)` before SQL or manager writes.
SQLite uses `BEGIN IMMEDIATE`. Lock in order
resource, ticket, operation. The caller commits or rolls back. Registration and
enqueue, claim and transition to running, and waiting cancellation and manager
cancellation must each share one transaction. Launch nothing before a known
successful commit.

On conflict, close the transaction before asking the status provider about the
returned exact owner. `reconcile_blocker` queries status outside its transaction
and releases only a still-matching owner after `finished`, meaning task
completion and cleanup are both confirmed. `live`, `unknown`, provider errors
and database errors do not authorize release. Retry in a fresh transaction;
waiting and cancellation of the waiter occur outside it. A non-head waiter
may have no blocker. Cancel its ticket in the same transaction as the
manager operation.

A commit exception may have an unknown outcome: never assume rollback or
launch a task blindly. Inspect persisted ticket and manager state in a new
session; if either outcome cannot be established, do not start a competing
operation. Claiming the same active ticket is idempotent for reconciliation,
not permission to launch a second task. Manager integration must reconcile task
identity and ownership. Restart recovery, periodic scans, remote fencing and
GC are outside this module.

Only SQLite is supported. Optional PostgreSQL tests do not imply deployment
support. They require an explicitly configured `WGOCTOPUS_TEST_POSTGRES_URL`
pointing to a dedicated local test database whose name begins with `test_`.
Only localhost TCP addresses are accepted and URL query options are rejected.
Each test creates and drops its own randomly named schema; the test user needs
CREATE privileges. Never use a production server or database. SQLite uses
temporary files and serializes writers across resources.
The #23 integration must test combined transactions and manager races.

## Experimental manager guard

`manager_guard(resource_id)` serializes cooperating coroutines in one event
loop. Hold it over the caller-owned session, coordinator claim or release,
manager state update, and the caller's commit. Call `guard.committed()` only
after commit returns successfully, before leaving the guard. On an exception,
cancellation, or missing acknowledgement after a guarded operation, the guard
fails closed for that resource. A new guard also starts closed, including for
resources whose persisted tickets are released. Call `await guard.reconcile(check)`
outside a guard context: the async callback receives the resource ID and must
return exactly `True` only after confirming durable manager state and actual
task completion and cleanup. False, unknown, errors and cancellation leave the
guard closed. Reconciliation holds the same lock as admission. The callback must
not reenter the guard. An already-active ticket is not a launch authorization.

For synchronous database work, use the worker-backed interface instead of
blocking the event loop. The synchronous callback receives a fresh session; it
uses the session-based coordinator functions directly and must not manage the
transaction, retain the session, or access other resources. For example:

```python
class FakeManager:
    async def enqueue(self, factory, identity):
        guard = manager_guard(identity.resource_id)
        return await guard.run_transaction(
            factory, identity.resource_id,
            lambda session: enqueue(session, identity),
        )
```

Reconcile the guard before the first transaction. The worker begins, commits or
rolls back, and closes its own session. An error or cancellation closes admission
until reconciliation; cancellation waits for the worker even if repeated, and
the transaction may already have committed. For claim operations, check for an
already-active ticket before treating the result as launch authorization; the
async-owner-only `guard.claim()` cannot be called from the worker.

This guard is not a complete integration: low-level claim, release and
reconciliation remain callable without it. All manager paths must use the same
process-local guard and one event loop.
The operation manager integration is described below. Do not infer cleanup
from a released ticket or use this interface alone as a production safety
guarantee.

SQLite fake-manager tests persist exact operation identity and cleanup
confirmation alongside release in one transaction, then re-read both in a fresh
session after lost acknowledgement and simulated restart. This models durable
evidence only. Manager tests separately cover actual local task completion
and cleanup with FIFO integration. Multi-process fencing and PostgreSQL
recovery integration remain outside the supported scope.

## Operation manager status and retention

The operation manager is not yet wired into application startup or shutdown.
Recovery assumes the [single-instance deployment](architecture.md#storage-and-recovery):
one manager on one event loop after the previous instance has stopped. Detecting
or excluding another instance is outside the contract. Recovery is not a
liveness check.

After the previous manager has stopped, recovery cancels waiting operations,
marks active operations interrupted with an unknown outcome, and releases their
local tickets without replaying work. This neither proves remote work has stopped nor indicates SQLite corruption.
Executors must prevent external overlap; the shared remote flock and its SSH
failure semantics belong to #21. A database error or uncertain commit during
a FIFO mutation quarantines the affected resource until safe reconciliation.

Operation and coordinator records have no automatic retention policy yet. They
can grow indefinitely. Do not manually delete active or waiting tickets,
interrupted operations, or their associated records to clear quarantine. A
coordinated garbage collection policy is tracked separately in #22.

### OperationManager public contract

Before admitting work, call
`recover_pending(resource_ids)` with all new resource IDs, or call
`recover_resource(id)` before first use. `recover_pending` also recovers all
persisted resource IDs, including those without outstanding tickets. Recovery
must never run concurrently with a live manager for those resources.

`register` creates a durable queued operation, `start` attempts one claim and
returns its claim result, `cancel` requests cancellation, and `wait` returns a
terminal result. A failed claim can be retried after the blocker finishes.
`wait` shields a local task from caller cancellation and reads the durable terminal
state; it raises `LookupError` for a mismatched identity or a nonterminal attempt
without a local task, and propagates task/finalization failures. `status` reports
only local task liveness (`LIVE`, `FINISHED`, or `UNKNOWN`), not durable state;
completed entries may be evicted. `cancel` returns whether it cancelled a waiting
ticket, notified the executor or repaired intent, not whether execution has stopped;
executors can suppress cancellation and return normally. Use `wait` for the outcome.

`OperationResult` carries `state`, `result`, and `error`; results must be JSON
serializable, otherwise the operation fails with a serialization error. A cancelled
operation has no successful result. `shutdown` rejects new work and waits for local cleanup; FIFO write failures
quarantine the resource and may make shutdown fail. A lost FIFO commit acknowledgement
requires recovery after the previous owner has stopped; never blindly relaunch.

Executors must ensure cleanup completes before returning or propagating
`CancelledError`, including self-cancellation or further cancellation during
asynchronous cleanup. The manager cannot distinguish abandoned cleanup from
completed cleanup. If that contract cannot be met, do not use this manager to
protect the resource. Remote work requires separate fencing.

### Cooperative cancellation (#23)

Every call to `await manager.start(identity, executor)` requires an executor
that accepts one positional `AttemptContext` and returns an awaitable. The
context carries the full `ctx.identity`. There is no zero-argument fallback
or mode flag. Cancellation and shutdown signal the context without injecting
exceptions into running work. If cancellation wins before executor entry,
the manager skips invocation and finalizes an acquired ticket as cancelled.

```python
async def executor(ctx):
    generation = await ctx.wait_cancel()
    while not await try_stop():
        generation = await ctx.wait_cancel(after=generation)
    ctx.acknowledge_cancel()
    await cleanup()
    raise asyncio.CancelledError
```

On the owning loop, `ctx.cancel_requested` stays true after the first request.
Each explicit `cancel(identity)` before acknowledgement advances the generation;
shutdown also requests cancellation. A waiter sees the latest generation even
if several requests arrived before it waited. There is no timer or forced stop.
Acknowledgement returns true once, only after a request, and stops further
notifications. It is not proof of completion. Return normally for success,
raise an ordinary error for failure or propagate cancellation after cleanup.
An unresponsive executor can keep shutdown waiting indefinitely.

`manager.cancellation_status(identity)` is a synchronous local snapshot or
`None` for an unknown/evicted attempt. `requests` counts notifications,
`acknowledged` records executor acceptance, and `durable` means the manager
confirmed `cancelling`, not that this is still the current database state.
These observations do not survive restart or replace FIFO `status` or `wait`.

Local signaling precedes database I/O. For a known started attempt the guard
serializes an intent-only transaction: neither `running` nor `cancelling`
changes FIFO ownership. On a database error the caller can retry even after
acknowledgement. A fresh transaction checks the exact active ticket and attempt,
repairs `running -> cancelling` or confirms an earlier commit. Finalization may
win instead; it accepts either state and commits the actual terminal outcome
and ticket release together only after the executor exits. No retry relaunches
work or overwrites a terminal result. Uncertain FIFO mutations (including
queued cancellation, claim and release) still quarantine the resource.

### Remote lock helper status

Provisioning and SSH key rotation acquire the same root-owned
`/run/lock/wgoctopus-operation.lock` through a dedicated SSH channel before
remote changes. Provisioning retains the original connection across the
management handoff until remote work finishes. Acquisition waits up to 120
seconds; failure prevents the operation from proceeding. The lock is
cooperative and does not fence commands or services that outlive the holder
channel: an SSH disconnect does not prove remote work has stopped.
