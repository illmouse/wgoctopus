# Issue 16 isolated test rollout and rollback

Status: isolated integrated placement-to-real-daemon packet test passed on the
combined worktree. This remains a draft for a separately authorized rollout, not
authorization to deploy.

## Release gate evidence (2026-12-23)

The combined worktree was `issue/16` at `f7b316224d076d595ba713038bd8f288ad5e2328`
with uncommitted integration changes. The locally cached `origin/HEAD` was
`origin/main` at `af52244d473c7a26d317acc214aa9cb98d325d80`, also the branch
upstream and an ancestor of HEAD. No remote refresh was performed. That base is
`Complete reviewed dangerous apply workflow (#13)`. The results below apply to
this combined worktree, including the untracked lab and packet fixtures, not to
the commit alone.

From the repository root, using the existing local Go 1.24.13 toolchain and
Python 3.12 environments, the following commands ran:

```sh
PATH=/tmp/wgoctopus-go-toolchain/go/bin:/usr/sbin:$PATH go test -count=1 ./...
(cd orchestrator && /tmp/wgoctopus-ci312/bin/python -m pytest -q)
(cd bot && /tmp/wgoctopus-notification-venv/bin/python -m pytest -q)
```

Go passed; opt-in namespace tests are skipped by the ordinary suite. The
orchestrator suite reported 651 passed, 6 skipped, 6 warnings; the bot suite
reported 15 passed. The Python warnings include dependency deprecations. A first
bot run using the orchestrator environment failed collection because `telegram`
was absent; the bot environment above supplied it.

The following lab commands require Linux unprivileged user, network and mount
namespaces, `ip`, `mount`, `iptables` on PATH, `/dev/net/tun`, and the existing
Python dependencies. They use ephemeral local SQLite and loopback addresses. The
daemon binary used was `/tmp/issue16-daemon-JuInlW/amneziawg-go`, SHA-256
`a3b90b7310854c6d6eeb7eb0aea3d8bb65afc81554393d40182b610438a6356b`; its source
checkout was at `08fe3d33bbb116be09a6183d02609311b8b0c9e8` with local bind
changes. These temporary paths and that patched binary must exist to reproduce
the exact run; substitute equivalent absolute paths only after verifying them.

```sh
export PATH=/tmp/wgoctopus-go-toolchain/go/bin:/usr/sbin:$PATH
go build -o /tmp/issue16-gate-lab-agent ./cmd/issue16-lab-agent
PYTHONPATH=orchestrator/src /tmp/wgoctopus-ci312/bin/python orchestrator/tests/lab/issue16_ssh_driver.py /tmp/issue16-gate-lab-agent /tmp/issue16-daemon-JuInlW/amneziawg-go
PYTHONPATH=orchestrator/src /tmp/wgoctopus-ci312/bin/python orchestrator/tests/lab/issue16_review_packet.py /tmp/issue16-gate-lab-agent /tmp/issue16-daemon-JuInlW/amneziawg-go
export WGOCTOPUS_TEST_REAL_BIND_PACKET=1 WGOCTOPUS_TEST_REAL_DAEMON=/tmp/issue16-daemon-JuInlW/amneziawg-go
export WGOCTOPUS_HOST_USERNS=$(readlink /proc/self/ns/user) WGOCTOPUS_HOST_NETNS=$(readlink /proc/self/ns/net) WGOCTOPUS_HOST_MNTNS=$(readlink /proc/self/ns/mnt)
go test -count=1 -v ./internal/manager -run '^TestFrozenBindRealPacketIsolated$'
```

The SSH driver rejected a mismatched host key and verified the pinned host-key
receipt, health and revision 1. The integrated driver created and published a
bound placement, reviewed a plan containing `192.0.2.10`, executed that exact
plan through pinned SSH, and refused both review-token replay and direct plan-ID
replay. Plan ID was
`4afc3ec942df7916fb18dcbf17308846dbe5fab37544e923740ae7e0c4043ace`; the
receiver observed a 668-byte UDP packet from `192.0.2.10`. After approval and
execution, the test sets a lab-only peer endpoint and keepalive directly via
UAPI to trigger that packet: the endpoint is not part of the reviewed plan.
Initial runs without `/usr/sbin` on PATH timed out during agent boot; adding it
made both drivers pass.

The separate real-daemon manager fixture passed set, change and clear: sources
were respectively `192.0.2.10`, `192.0.2.20`, and `192.0.2.30` (wildcard route
selection), with 148-byte packets. It also checks stale plan refusal and live
state. This is not an end-to-end placement matrix for change, clear, restart,
failover, failure injection, or inbound filtering. The ordinary suite exercises
#13 stored-plan and pinned-management checks, including missing proof and key
mismatch; the lab verifies exact execution and replay refusal but does not prove
every stale-plan or deployment scenario.

The compatibility tests exercise populated SQLite 0033 to 0035, downgrade and
re-upgrade, plus simulated mixed-agent responses. The integrated lab migrates a
fresh temporary database through 0035. Neither proves migration of a real
production snapshot, a complete deployed-version interoperability matrix, or
reconstruction of acknowledgement evidence after downgrade. Those remain
separate rollout checks.

Reviewed admission requires a verified persisted and applied state, supported
frozen operations, owned daemon and routing receipts, observable live bind state
for a bound interface, and unchanged observations at execution. The review must
show the exact operations, including the launch bind. Unsupported or stale plans
are refused. A partial failure leaves an uncertainty marker: do not remove it in
a live runtime or adopt matching foreign routes. Restore a known-good state in a
clean environment and compile a new plan.

## Rollout (separate authorization)

1. Record the test orchestrator and agent image digests, node state, and SSH access.
   Take and verify an orchestrator database snapshot and separately export its key,
   following `backup-restore.md`. Keep the old image and matching snapshot.
2. On an isolated copy, upgrade the database through migrations 0033-0035 and
   verify existing placements, node identities and revision history survive.
   Migration 0034 adds `placements.bind_ack_required` with a false default; 0035
   adds verified acknowledgement fields to `node_observed`. Check SQLite foreign
   keys and compare preserved values on the isolated copy. Check new orchestrator
   with the old agent before enabling a bind; verify no
   bind field is sent for existing unbound placements.
3. Install the tested agent build on the disposable node only, verify its SSH host
   key and actual endpoint against the stored trusted identity via the existing
   #13 procedure. Verify management account and credential access before handoff
   or cleanup; stop on identity mismatch. Select a locally assigned IPv4 address.
   Review the retained operations and apply the reviewed placement only if all
   ownership and freshness preconditions hold. Preserve the saved plan and review
   evidence for audit; a retained execution plan is freshness-bound, not a reusable
   rollback artifact. If observations or identity change, refuse it and compile
   and review a new plan rather than silently replacing the saved one.
4. Check agent revision, checksum and runtime verification, then confirm the daemon
   UDP socket is bound to the selected address, receives traffic on that address,
   and does not receive on a different local address. Check restart recovery,
   clearing the bind, and failover acknowledgement. Record all results.

## Rollback (separate authorization)

Stop test changes and reconciliation; restore the pre-upgrade test DB
 snapshot and matching key with the old orchestrator image using the restore
procedure. Restore the old agent image and its matching saved state on the test
node. Verify health, SSH access, desired/applied revision, wildcard UDP behavior
and connectivity. Changes after the snapshot are lost; do not feed a state with
`bind_ip` to an old agent. Never use an Alembic downgrade as the rollback method.

Downgrading 0035 to 0033 drops the verified acknowledgement fields and 0034's
`bind_ack_required` flag. Re-upgrading creates empty acknowledgement fields and
a false default; it does not reconstruct the lost evidence. The 0033 `bind_ip`
can remain populated, so do not treat it as verified after a downgrade. Preserve
the pre-rollback database snapshot, saved plan and review/audit evidence
separately; restore the matching pre-upgrade snapshot and re-establish identity
and verification before further changes.

## Agent startup for reviewed owned launches

The production agent defaults to its legacy daemon lifecycle. For a fresh,
separately authorized test deployment using the bundled `amneziawg-go` image,
opt in to exclusive inherited-TUN ownership and independently enable reviewed
execution, for example:

```sh
docker run --rm --network host --cap-add NET_ADMIN --device /dev/net/tun \
  -v /path/to/token:/run/token:ro -v /path/to/state:/var/lib/wgoctopus \
  wgoctopus-agent:dev --listen 127.0.0.1:18080 --token-file /run/token \
  --owned-tun --reviewed-execution
```

Alternatively set `WGOCTOPUS_OWNED_TUN=true` and
`WGOCTOPUS_REVIEWED_EXECUTION=true` in the container environment. Flags override
environment defaults. The supervisor creates an exclusive non-persistent TUN
and passes its descriptor to a compatible daemon; it retains the descriptor
until the child is reaped. Existing or foreign interfaces are not adopted.
This changes the lifecycle for all daemon launches by that agent, so use a
compatible daemon and a clean, isolated state when evaluating it. The option
does not enable reviewed execution or bypass review, ownership, or freshness
checks; existing state and foreign resources still require those checks.
