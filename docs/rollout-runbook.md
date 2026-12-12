# Rollout & Upgrade Runbook

How to ship new versions of the orchestrator, the node agent and the bot, and how to
roll back. Applies to a single self-hosted deployment (one orchestrator, `workers=1`).
Deployment manifests are intentionally out of scope — each operator deploys their own;
see `deploy/README.md`.

Status: this is the interim procedure. Backup/restore tooling and the procedure are in
[backup-restore.md](backup-restore.md); the restore drill is still pending and must be
run before production reliance.

## 1. Components and images

| Component | Image | Notes |
|-----------|-------|-------|
| Orchestrator | `ghcr.io/illmouse/wgoctopus-orchestrator` | runs migrations on start |
| Agent | `ghcr.io/illmouse/wgoctopus-agent` | Docker, one container per node |
| Bot | `ghcr.io/illmouse/wgoctopus-bot` | independent of the data plane |

Tag convention (CI, `.github/workflows/*.yml`): `main-latest` (tip of `main`), full
commit SHA, `vX.Y.Z` release tags, and `latest` only on release tags (a tag ending
`-b` is a beta/pre-release and is not tagged `latest`). Pin a specific tag (never
`:latest`) for reproducible rollouts.

The agent version is baked into the binary at build time
(`-ldflags "-X main.version=${VERSION}"`) and surfaced as the image label
`org.opencontainers.image.version`; after a successful agent update the orchestrator
records it on the node (`node.agent_version` / `node.agent_image_id`).

## 2. Upgrade order (canonical)

1. **Orchestrator first.** Deploy the new orchestrator image. On start it applies
   migrations automatically (forward-only, §5). It must keep driving the *old* agents
   until they are rolled (the N-1 compatibility window, below).
2. **Verify the orchestrator** (§7) before touching any node.
3. **Agents, rolling (Stage G, §4).** Roll the new agent image to nodes in batches.
   Never big-bang: a rolling rollout caps the blast radius of a bad agent image.
4. **Bot** last — it is independent and optional.

**Compatibility window (policy):** the orchestrator at version N must remain compatible
with agents at N-1 (and ideally N-2). This is what makes the order above safe: the
control plane learns the new features first, then the data plane is migrated gradually.

## 3. Backup and restore

Full procedure: [backup-restore.md](backup-restore.md). Before any upgrade:

1. **Snapshot the live SQLite DB** with the online backup command (safe while the
   orchestrator runs; includes committed WAL data, verifies integrity, never overwrites
   without `--force`):
   `wgoctopus-orch backup --db "$WGOCTOPUS_DATABASE_URL" --out "/secure/backups/wgoctopus-$(date -u +%Y%m%dT%H%M%SZ).db"`
2. **Export the master key separately:**
   `wgoctopus-orch export-key --db "$WGOCTOPUS_DATABASE_URL" --out "/secure/keys/master.key.bak"`
   (writes mode `0600`; `--force` to overwrite). Do not store it in the same archive,
   volume, or credentials as the DB snapshot.
3. **Verify the pair** on an isolated destination: `PRAGMA integrity_check` is `ok`,
   the schema version matches the image (or migrates forward), and the app starts with
   the restored key and passes `/healthz`. A wrong key must be refused.

Because migrations are forward-only, the DB snapshot **plus its matching orchestrator
image** is the rollback unit (§6). A DB without its master key (or vice versa) is
useless — keep both, stored separately. The restore drill in `backup-restore.md` is
still pending and must be run before production reliance.


## 4. Agent rollout via Stage G

Stage G = agent image delivery + the "Update agent" action.

Delivery modes (`agent_delivery_mode`, default `pull`):

- `pull` — the node runs `docker pull` of `WGOCTOPUS_AGENT_IMAGE`
  (default `ghcr.io/illmouse/wgoctopus-agent:latest`).
- `push` — the orchestrator stores a compressed archive
  (`agent_images.py`, dir from `agent_image_store_dir`) and streams it to the node,
  which `docker load`s it. For air-gapped nodes.

To roll a new agent version:

1. Publish the new image (CI) and/or upload and activate an archive:
   `POST /v1/agent-images/{ident}/activate`.
2. Per node (or batch), trigger the update:
   - UI: **Update agent** button (`POST /ui/nodes/{node_id}/agent-update`), or
   - REST: `POST /v1/nodes/{ident}/provision` with `force_image=true`.
   This re-pulls/re-loads the image, verifies its ID/digest, recreates the container
   (`run_agent` step, hashes the image id into the container spec so it recreates on
   change), records `node.agent_version` / `node.agent_image_id`, and emits an
   `agent.updated` event.
3. Verify the node card shows the new version, the agent `/healthz` is healthy, and
   metrics flow.

## 5. Migration policy

- Migrations live in `orchestrator/migrations/versions/` (currently head `0028_ssh_key_rotation`).
- Applied automatically on orchestrator start, gated by `WGOCTOPUS_AUTO_MIGRATE`
  (default `true`). Set `false` to apply manually — the CLI commands that touch the DB
  (`bootstrap`, `import`, `rotate-*`, `reset-*`) also call `upgrade_to_head()`.
- **Forward-only.** Every migration has a `downgrade()`, but it is exercised by tests
  only; there is no production downgrade CLI and no `stamp`. To undo a migration,
  restore the pre-upgrade DB snapshot and redeploy the matching old image (§6).
- Run exactly one orchestrator instance per DB (`workers=1`); never run two instances
  concurrently against one SQLite database during an upgrade.

## 6. Rollback

**Orchestrator (image + migration):**

1. Stop the orchestrator.
2. Restore the pre-upgrade SQLite snapshot (and the matching master key, if it changed).
3. Redeploy the previous orchestrator image (whose schema matches the restored DB).
4. Verify the applied revision matches the old image's head, then check health.

**Agent (per node):**

1. Re-activate an older archive (`POST /v1/agent-images/{ident}/activate`) or point
   `WGOCTOPUS_AGENT_IMAGE` at an older tag.
2. **Update agent** (or re-provision with `force_image`) to recreate the container from
   the old image. No migration is involved — the agent version is a recorded field only.

**Node desired-state:**

- `restore_revision` re-publishes a previous node revision and pins the node
  (`reason="restore"`), blocking auto-reconcile until unpinned. Retention is
  `WGOCTOPUS_REVISION_HISTORY_KEEP` (default 50).

## 7. Verification

- Orchestrator: `GET /healthz` → `{"status":"ok"}`, and `GET /metrics` is scrapeable.
- Nodes: statuses in the UI (probe / handshake / reconcile) stay green.
- Alerting: no new alerts during or after the rollout; `agent.updated` and reconcile
  events in the audit trail.
- After an agent rollout, confirm every node reports the intended version before
  proceeding to the next batch.

## 8. Common pitfalls

- Pinning `WGOCTOPUS_AGENT_IMAGE` to `:latest` makes rollback unpredictable — pin tags.
- Forgetting the master key when backing up the DB makes the snapshot undecryptable.
- Rolling agents before the orchestrator has been verified can leave new agents driving
  against an old control plane outside the compatibility window.
- Running two orchestrator instances against one DB during migration can corrupt it.

## Unified isolation and usability release (2026-12-12)

Release all three components from one committed source SHA. The agent workflow
passes that full SHA as VERSION; verify the published binary with --version and
pin image digests before GitOps promotion. Never publish a dirty checkout under
its parent commit's SHA. Verify the same SHA reached GitHub and all three image
workflows completed; path-filtered workflows alone are not a publication receipt.

Included changes: node-wide instance isolation and subnet conflict validation,
scalar Disable H headers, DNS endpoint support with literal hop-IP guards,
server-generated peer hash names and bot creation without a name prompt, instance
Overview placement/hop controls, explicitly global failover editor, configured
effective egress/SNAT sources, CIDR help, and node-identifying reconcile alerts.
Hop removal confirmation gates the HTMX POST. Topology issue #5 is not included.

Before agent rollout, inspect existing server addresses and placements for IPv6
and overlapping IPv4 subnets on each node. Incompatible persisted state can fail
validation on startup; do not upgrade affected nodes until corrected through an
explicitly reviewed configuration change. Require IPv4 and IPv6 filter support.
Use the canonical orchestrator -> rolling agents -> bot order above, with a
verified backup and separately retained master key. Check agent image identity
and installed isolation rules, not health alone; see [network-isolation.md](network-isolation.md).

Source verification before publication: orchestrator 75 tests, bot 11 tests,
Go tests and vet, namespace kernel/IPv4 UDP packet tests, and Chromium smoke at
1440/390/320 px. This is not a production verification record. Packet coverage
does not establish TCP, IPv6 traffic, or encrypted VPN transport behavior; browser
coverage does not establish other engines or a full dark-mode/zoom matrix.
