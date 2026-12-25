# Issue 20 recovery evidence concurrency boundary

`recovery_evidence` refreshes and validates the relevant node, credential,
handoff, job, and history rows. It deliberately does not use a global maximum
job ID as a concurrency watermark: IDs are not commit-order evidence, and a
global check makes unrelated nodes interfere with one another.

On PostgreSQL, a transaction can allocate a lower job ID and commit after a
higher-ID transaction. A maximum-ID comparison can therefore miss the late
commit. With SQLite's legacy transaction control, a `SELECT` does not
necessarily begin a database transaction, so successive evidence queries may
not share one read snapshot. Neither backend's reads prove quiescence against
concurrent writers.

The production writer paths currently include `Provisioner.create_job` (job
and pending-step inserts), the runner's claim and step/job state transitions,
retry/checkpoint setup and checkpoint restoration, network mutation
reservation/completion, legacy mutation/key intent and result helpers, and
restart/interruption handling. They run in separate transactions; runner writes
also occur across multiple short transactions. Thus locking only job creation
or only the evidence query would leave gaps.

A complete guarantee requires every in-scope writer to acquire the same
per-node lock (or an equivalent database-enforced protocol), with a lock scope
that covers the evidence read window and protected mutation boundary.
The minimum viable implementation is a persisted per-node generation/lease
protocol, not a process-local mutex:

1. Add `node_operation_fence(node_id PRIMARY KEY, generation BIGINT NOT NULL,
   owner UUID NULL, expires_at TIMESTAMP NULL)` in an Alembic migration. Acquire
   and renew by conditional `UPDATE ... WHERE owner IS NULL OR expires_at < now`
   and check exactly one updated row. Use database time; fail closed on missing
   table, timeout, or ambiguous commit. Every operation has a unique owner and
   monotonically increasing generation (fencing token).
2. PostgreSQL must serialize on the fence row in each protected transaction;
   SQLite uses `BEGIN IMMEDIATE` and the same fence row. Transactional locks
   protect DB state only. Every protected DB transaction must verify the owner,
   generation, and unexpired lease while holding that lock. A transaction that
   verified before expiry can still write and commit after expiry, but blocks
   reassignment until it ends; it does not prove that the lease remained live
   throughout the transaction. A transaction that starts verification after
   expiry or reassignment must fail. Do not equate lock release or SSH
   disconnect with remote completion.
3. Use a single shared `with_node_fence(node_id, owner)` entry point at these
   boundaries: `Provisioner.create_job` (job plus pending steps); runner claim
   and every step/job transition; retry/checkpoint setup and restore; network
   mutation reservation and completion; legacy mutation/key intent and result
   helpers; restart/interruption handling; and `recovery_evidence` from its
   first read through the protected decision. Where these currently span short
   transactions, pass and verify the fence generation in each transaction;
   never claim an outer DB transaction spans SSH.
4. Roll out fail-closed: migration first, then deploy code that refuses the
   protected operation unless the fence schema is present and all database
   writes carry/verify its generation. Drain and stop every old replica/worker
   before enabling the feature. Mixed old/new writers are unsupported; do not
   enable remote mutation until deployment inventory proves no old writer is
   active. Test two independent processes against each backend, lease expiry
   and stale-owner rejection, transaction rollback, and every writer boundary.

The standalone fence primitive and migration have since been added and tested
in `orchestrator/tests/test_node_fence.py`. They are an opt-in laboratory
component only: no production writer calls them, and they do not establish
recovery quiescence. In particular, do not treat migration presence or a
successful fence acquisition as authorization to run legacy recovery.

This is not an implemented production safeguard. The current writer paths span
multiple transactions and remote work, so neither the prototype nor advisory
locks confined to one transaction safely establish quiescence. These evidence
checks do not authorize enabling remote mutation.

The lab subset is deliberately limited to validating acquisition, expiry,
stale-generation rejection, per-node independence, and transaction-scoped
verification. A safe production integration still needs the shared protocol
at every writer boundary listed above, generation checks on every protected
database write, and a remote-operation completion protocol; old processes must
be drained before enabling any protected operation. Job creation alone is not
a safe boundary because existing runners and legacy paths can still write
without the fence.
