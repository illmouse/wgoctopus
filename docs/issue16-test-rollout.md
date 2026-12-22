# Issue 16 isolated test rollout and rollback

Status: disposable namespace tests cover public retained-plan bind set, change and
clear, stale-plan refusal, readback failure and clean restore followed by a fresh
bound plan. Separate isolated real-daemon UDP checks passed; these are not an
end-to-end production rollout. Use this procedure only on a new disposable test
node after verifying the actual images, database compatibility and SSH identity.

Reviewed admission requires a verified persisted and applied state, supported
frozen operations, owned daemon and routing receipts, observable live bind state
for a bound interface, and unchanged observations at execution. The review must
show the exact operations, including the launch bind. Unsupported or stale plans
are refused. A partial failure leaves an uncertainty marker: do not remove it in
a live runtime or adopt matching foreign routes. Restore a known-good state in a
clean environment and compile a new plan.

1. Record the test orchestrator and agent image digests, node state, and SSH access.
   Take and verify an orchestrator database snapshot and separately export its key,
   following `backup-restore.md`. Keep the old image and matching snapshot.
2. On an isolated copy, upgrade the database through migrations 0033-0035 and
   verify existing placements, node identities and revision history survive.
   Check new orchestrator with the old agent before enabling a bind; verify no
   bind field is sent for existing unbound placements.
3. Install the tested agent build on the disposable node only, verify its SSH host
   key via the existing #13 procedure, and select a locally assigned IPv4 address.
   Review the retained operations and apply the reviewed placement only if all
   ownership and freshness preconditions hold.
4. Check agent revision, checksum and runtime verification, then confirm the daemon
   UDP socket is bound to the selected address, receives traffic on that address,
   and does not receive on a different local address. Check restart recovery,
   clearing the bind, and failover acknowledgement. Record all results.

Rollback: stop test changes and reconciliation; restore the pre-upgrade test DB
 snapshot and matching key with the old orchestrator image using the restore
procedure. Restore the old agent image and its matching saved state on the test
node. Verify health, SSH access, desired/applied revision, wildcard UDP behavior
and connectivity. Changes after the snapshot are lost; do not feed a state with
`bind_ip` to an old agent. Never use an Alembic downgrade as the rollback method.
