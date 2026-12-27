# Resource coordinator contract

The coordinator handles admission, not task lifecycle. `resource_id`,
`operation_id`, `attempt_id` and `ticket_id` are immutable opaque strings. A
retry uses a new operation, attempt and ticket. One attempt uses one resource.
Terminal rows must be retained until safe GC is implemented separately. FIFO
is the order of committed enqueues serialized per resource.

Start a fresh session with `begin(session)` before SQL or manager writes.
SQLite uses `BEGIN IMMEDIATE`; PostgreSQL locks the resource row. Lock in order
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

PostgreSQL tests require an explicitly configured `WGOCTOPUS_TEST_POSTGRES_URL`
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
process-local guard and one event loop; multiple processes need external fencing.
The real callback and manager integration belong to #23. Do not infer cleanup
from a released ticket or use this interface alone as a production safety
guarantee.

SQLite fake-manager tests persist exact operation identity and cleanup
confirmation alongside release in one transaction, then re-read both in a fresh
session after lost acknowledgement and simulated restart. This models durable
evidence only: actual task completion and cleanup, real manager integration,
multi-process fencing, and PostgreSQL recovery integration remain unverified
and belong to the separate #23 integration.
