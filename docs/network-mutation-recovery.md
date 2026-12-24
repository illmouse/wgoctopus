# Interrupted provisioning network writes

An address step can lose its SSH connection after a live address or a persistent
network configuration has already changed. A network mutation intent blocks
address and node network edits, node deletion, and further provisioning even
after a failed or cancelled job. A legacy interrupted address step is reserved
on upgrade because its remote outcome is unknown. A reservation is not proof
that anything changed.

Recovery requires an administrator with host and database access; there is no
automatic reconciliation or UI release action. Do not clear the reservation
merely because the address is absent from `ip addr`: a persistent configuration
may still reapply it.

1. Stop all orchestrator instances and workers; ensure the interrupted remote
   command is no longer running. Take a consistent database backup, including
   SQLite WAL state (use the SQLite backup API, not a copy of the main file).
2. Identify the node and every unresolved `provision_jobs.network_mutation_intent`
   for it. Preserve the job journal and intent as incident evidence. Legacy
   intents have no plan; inspect the job log and host configuration manually.
3. Using an independently verified management path, inspect live addresses and
   all applicable persistent configuration, including netplan, systemd-networkd
   drop-ins, ifupdown and NetworkManager connections. Compare with the recorded
   plan and the registered address rows. Correct or remove partial changes as
   appropriate, preserving unrelated configuration. Verify connectivity and
   persistence, including any network manager apply/reload outcome. If the
   desired result is ambiguous or cannot be verified, leave the intent intact.
4. With all workers still stopped, use a database transaction to lock the node,
   confirm no queued or running job exists and recheck the exact job IDs and
   intent values. Set `network_mutation_intent` to SQL NULL only for the
   independently reconciled jobs, record who approved the recovery and evidence
   in the operational incident log, and commit. Do not delete the job or node.
   For SQLite acquire `BEGIN IMMEDIATE`; for PostgreSQL lock the node row with
   `SELECT ... FOR UPDATE`. Restart workers only after commit.
5. Recheck the node and run a manual address scan. Retry or start provisioning
   only after reviewing other handoff/checkpoint recovery requirements; clearing
   this reservation does not make an interrupted mutation automatically retryable.

This procedure requires operational judgement and direct database access; it
is not a substitute for an audited recovery API. Never run it against production
without the appropriate change authorization.
