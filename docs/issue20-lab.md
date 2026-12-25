# Issue #20 — recovery lab

This is a work-in-progress test record, not approval to deploy or to mutate
legacy recovery state. The connected legacy recovery path remains fail-closed.

## Environment (2026-12-24)

- Proxmox `PVEMF`, `pve-manager/9.1.7`, VM 103 `awg-test-01`, Debian 13.8.
- VM tools: Python 3.13.5, OpenSSH 10.0p2, util-linux flock 2.41.5.
- k3s v1.34.6+k3s1, namespace `wgoctopus-issue20-lab`; the temporary
  `issue20-runner-safe` pod uses Python 3.12.16, AsyncSSH 2.25.0 and pytest
  9.2.0. It has no mounted Kubernetes service-account token or production
  database. The test target is VM 103 only.
- An ephemeral test SSH key was created in the runner and its public key added
  to the previously absent `/root/.ssh/authorized_keys` on VM 103. The VM host
  key was obtained separately via the Proxmox guest agent and pinned in the
  runner. Do not remove the test access while an operation may still be running.
  The private key is in the temporary pod and is lost when that pod is removed.
- `qm snapshot 103 issue20_before` failed with `snapshot feature is not
  available`: both disks are on `data` LVM linear volumes. No snapshot exists.
  Do not assume snapshot rollback is available for destructive tests.

## Executed tests

With the test key and pinned host key in an `ISSUE20_LAB_KEY_DIR` containing
`client_key` and `known_hosts`, and the repository and development dependencies
available in the runner:

```sh
ISSUE20_LAB_HOST=192.168.2.36 ISSUE20_LAB_PORT=22 \
ISSUE20_LAB_KEY_DIR=/path/to/lab-keys \
python -m pytest -q tests/test_issue20_remote_guard.py
```

Result: **12 passed** (seven shell-guard tests, a durable-result lost-reply
test, two durable-guard concurrency tests, and two successor-chain tests).
Tests use per-test directories under VM 103 `/tmp` and
cover concurrent validation and mutation, connection loss, parent termination
and an uncooperative child. The durable-result test loses the SSH response after
the result is persisted, verifies a retry, and refuses replay after the file
changes. These are isolated primitives, not an integrated recovery protocol.
The durable-guard tests run validation and mutation synchronously under the
same durable protocol lock and confirm a concurrent retry is refused in either
phase; a completed operation is replayed without a second effect.
The successor-chain tests hold the completed predecessor's guard while checking
and executing one identity-bound successor. This proves neither that old
untracked operations have stopped nor that the production recovery runner uses
the chain; those remain prerequisites.
The guard tests demonstrate that the guard does **not** stop
an earlier unguarded command; they do not prove a safe positive recovery.

An unprivileged pod with the SSH key and pinned host key verified a connection
to VM 103. A separate disposable suite pod without Kubernetes credentials ran
the orchestrator suite: **923 passed, 8 failed, 14 skipped**. Seven failures
were in `test_issue14_legacy_upgrade.py`. The eighth,
`test_bundled_operations_root`, rejected world-writable `/tmp` as a fixture
ancestor and passed when rerun with pytest's base directory under `/root`.
The skipped SSH-lab tests were run separately as above; their success does not
cover full positive recovery.

The suite was rerun after the recovery tests were updated: **952 passed,
19 skipped, 1 warning** with a private pytest base directory. The opt-in SSH
tests are among the skips and were run separately as above. The warning is a
Starlette/httpx deprecation warning.

### Legacy regression contract

The seven legacy-upgrade failures all use a migrated fixture containing older
jobs without remote completion evidence. The current gate refuses that history
before opening a connection. Three tests expected recovery or historical evidence
to be accepted; the four parameterizations of
`test_recovery_conflicts_never_follow_package_mutation` expect to reach a
package, token, or container check instead. Those tests now explicitly model
terminal jobs proven to have had no remote effects; their positive and conflict
assertions remain in place. Separate runner tests confirm that migrated unknown
history and contradictory no-effect claims fail before SSH, preserving the
handoff and temporary access. This does not provide completion proof for
untracked mutations or enable the disconnected mutation planner.

## Operator restrictions

Do not enable the disconnected legacy mutation planner or infer quiescence from
SSH disconnect, a completed local job, or availability of `flock`. If prior
remote work or a durable result cannot be proven, retain temporary access and
stop for manual reconciliation. The connected runner also rejects a
`preflight_no_effect` claim when historical mutating-step states or durable
mutation/key intents contradict it; this check is not remote completion proof.
### Safe operator procedure

Automated legacy recovery is currently unsupported. A legacy job failing with
missing remote-completion proof is terminal for that attempt: do not blindly
retry it, start a replacement recovery job, or interpret the failure as a
one-click repair path. No automatic VPN, package, service, key, or network
changes are authorized by this workflow.

1. **Read-only observation:** inspect the job state, error, and recorded step
   journal. Record what is known and what is uncertain. Do not treat a local
   `failed`/`succeeded` state, SSH disconnect, or `flock` availability as proof
   that a remote command stopped or completed.
2. **Read-only verification:** only where the runner's evidence gate permits
   it, scoped checks may connect to the host to compare existing state. They
   must not repair or reset anything. If a check cannot establish the expected
   state, stop; do not broaden it into a mutation.
3. Keep the existing bootstrap/temporary and manual access in place. Do not
   remove keys, reset credentials, restart services, alter VPN/network
   configuration, or otherwise attempt recovery without an operator/admin
   directing that action.
4. Contact the responsible operator/admin with the job ID, observed evidence,
   and unresolved uncertainty. Any production mutation or recovery requires
   explicit production approval and an independently reviewed procedure;
   this lab record is not that approval.

The final legacy-recovery evidence re-read is a conservative read-only
reconciliation check, not a common writer fence: another database writer can
change or insert evidence after that read and before the success record commits.
Accordingly, success is not a guarantee of globally current evidence or remote
quiescence; retain manual reconciliation for any uncertain concurrent activity.
The standalone package planner remains read-only: `apply_recovery` now refuses
missing packages before creating a local mutation reservation or invoking SSH.
The trusted-root file helper and remote guard are not an end-to-end VPN repair
protocol. No runner currently binds the evidence check, complete current-state
validation, guarded package operation, and durable remote result to one
identity-bound transaction; interrupted or legacy remote work still has no
quiescence proof. Thus this change intentionally does not repair VPN state or
enable package mutation.
Before any destructive VM test, establish and
verify an independent restore method; before production deployment, follow the
release process and obtain explicit approval.
