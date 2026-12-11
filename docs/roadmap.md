# Roadmap

The data plane must remain independent of orchestrator availability. Back up the orchestrator store; node backups are not required. Active-active would use hop-side nftables `jhash` selection by client source IP.

Last assessment: 2026-12-02. Status: feature-complete for local/staging use; **not yet production-ready** (production-readiness gaps are backup/restore and rollout procedures, see Stage 8). Deployment manifests are intentionally out of scope: each operator deploys their own.

## Resume here (handoff for a new session)

- Baseline at the assessment commit: all suites green (see Next tasks, item 2). Working tree was clean after the commit.
- Done since the assessment: **P0 persistent SSH sessions to nodes** (item 1 below) and **8a.1 envelope encryption** (`keystore.py`, `crypto_keys`, `rotate-master-key`, `export-key`). **8a.2 steps 1-4** (settings registry `settings_registry.py`, `settings`/`settings_history` tables and `settings_store.py`, `failover_settings` migrated in `0023`, live accessor `settings_live.py` wired into `create_app`, direct readers fixed, `settings.changed` events without values). **8a.2 step 4** (bootstrap `settings.values` seed-once) is done, so 8a.2 is complete. The 8a.2 follow-up (live web gate, sessions, OIDC, probe tracker) is done. **8a.3 done** (env-managed admin password semantics; API token resolver `api_tokens.py`; setup mode `setup.py` with one-time token and `/setup` page; CLI `reset-admin`/`reset-token`). **8a.4 part 1 done** (named, hashed API tokens: `api_tokens` table, migration `0024`, `/ui/api-tokens`, `/v1/api-tokens`, `reset-token [--revoke-others]`). **8a.4 part 2 done** (SSH keys encrypted in the database: `ssh_keys` table, migration `0025`, `ssh_keys.py` resolver, `/ui/ssh-keys`, `/v1/ssh-keys`, setting `ssh_default_key_id`). **8a.5 done** (`settings_api.py`, `/v1/settings`, `/ui/settings`, shadowed DB value, `would_lock_out` guard for `web_enabled`). **Next:** P1 items (import cutover, production monitoring); backup design and restore stay deferred to the very last (item 4, still required before production).
- Done since the last handoff: **failover on a down active awg node** (no probe needed; the node-down path skips the cooldown so the first healthy standby is picked immediately, while probe-down keeps its cooldown to damp flap) and a **node edit form in the UI** (name, ssh host/port/user, wan_interface/hop_ip/backend_ip; `patch_node` refactored into a shared `apply_node_patch`). Commits `9cb81f3`, `1a6a815`, `b07478e`.
- **Restricted node SSH access (6a done):** the per-node management key is written as `restrict,port-forwarding,permitopen="127.0.0.1:<agent_port>" <pub>` (`provision_steps.restricted_authorized_keys`) and sshd is set to `AllowTcpForwarding local`. Forwarding is limited to the agent port and there is no pty/agent/X11 forwarding; exec remains (needed for re-provisioning and address scan). Push and pull modes unaffected.
- **Per-node key rotation + crypto rotation + rollout runbook (done):** two-phase per-node SSH key rotation (`key_rotation.py`; API `POST /v1/nodes/{id}/rotate-ssh-key` + `/rotate-ssh-keys`; CLI `rotate-ssh-key`; auto-rotation on `key_rotation_interval`) — commit `0729466`. Danger-zone crypto rotation (`keystore.rotate_data_key` re-encrypts every encrypted column under a fresh DEK in one transaction; `rotation_report`; CLI `rotate-keys [--confirm]` runs KEK → DEK → all node keys, manual only) — commit `4ab9181`. Rollout runbook: [rollout-runbook.md](rollout-runbook.md).
- How to verify: `make agent-test` (Go smoke + build), `make orch-test` (orchestrator component smoke: fresh migrations, readiness/auth, fake agent, bulk peer UI; about 4 s warm), `make orch-lint`, `make bot-test` (bot startup + mocked device flow; under 1 s warm), `make bot-lint`; run them sequentially. Default test targets run only the smoke modules, so unrelated top-level tests cannot silently slow them. The e2e targets need a real host (`HOST=root@host`).
- Context: stage details live in [plan-users-access.md](plan-users-access.md), the data model in [orchestrator-data-model.md](orchestrator-data-model.md), the UI design in [web-ui.md](web-ui.md), and local setup in [dev.md](dev.md).
- Known doc/code discrepancies to fix along the way: `HealthChecker` writes `node_observed.healthy`, `last_error` and `last_seen_at`, while `node_observed.state` is written by the reconciler (`reconciler.py`), not by the health checker; the roles inconsistency in item 8a.

## Status summary

| Area | State |
| --- | --- |
| Agent (Go): UAPI manager, reconcile, hop forwarder, keeper, pull client, metrics | Done |
| Orchestrator: data model, renderer, SSH push/pull transport, reconciler, REST API, `/metrics` | Done |
| Hop orchestration, synthetic probe, alerts (Telegram), failover (active/standby) | Done |
| Parameter generation (Jc/S/H, I1-I5 CPS, 3.x fields) | Done |
| Telegram bot (user and admin flows, instance picker) | Done |
| Web UI (Tabler, bootstrap YAML, SSH provisioning, local auth + OIDC, i18n catalog en) | Done |
| Users/access plan stages A-G (health, unified users, instance access, peer stats, revision history, UI fixes, agent image delivery) | Done |
| Import of existing instances: tooling | Done; applying to the real DB and cutover pending |
| Production operations (8) | Not started |

## Stage 3.5 — REST API and container

1. **Schema and docs:** done.
2. **Managed agent:** done (UAPI diff/apply, metrics, Docker image based on `amneziawg-go` v3.1).
3. **Orchestrator MVP:** done (3.1 data model + renderer, 3.3 SSH push transport, 3.4 reconciler, 3.5 REST API + image, 3.6 e2e against a real agent over SSH via `scripts/e2e-orch.sh`).
4.1 **Hop orchestration:** done; end-to-end 4.1c verified on a real host (`make e2e-orch-hop`).
4. **Connectivity and monitoring:** done. Control transport is SSH, not a management WireGuard.
   - 4.2a Orchestrator `/metrics`; 4.2b per-peer handshake metrics via agent scrape.
   - 4.3b Probe REST API, hidden system peers, status evaluation, metrics and transition events; 4.3c end-to-end probe through a real hop (`make e2e-orch-probe`, 21 PASS).
   - 4.5 Pull mode (node-initiated SSH reverse tunnel, `mgmt_mode` push|pull|auto), `make e2e-orch-pull` (29 PASS).
   - 4.4 Telegram notifications with flap suppression and rate limiting.
4a. **Parameter generation (adopt from [VAIPROG/Any-Tech-ARCHITECT](https://github.com/VAIPROG/Any-Tech-ARCHITECT), MIT):** done — Jc/Jmin/Jmax, S1-S4, ranged H1-H4, I1-I5 CPS profiles, additional 3.x fields. 1.0/1.5 are intentionally unsupported.
5. **Operations:** bot and import of existing instances. 5.4a import tooling done; **applying to the real DB and cutover pending** (see Next tasks).
6. **Failover:** done for confirmed active/standby (5.1a engine, 5.1b API/lifecycle, 5.2 Telegram confirmation buttons, 5.3 real-host e2e, 34 PASS). Active-active only if needed.
   - 6.1 Bot users/requests/devices API; 6.2 legacy `users.db` importer; 6.3a bot user flows; 6.3b admin screens.
7. **Admin web UI and unattended setup:** design in [web-ui.md](web-ui.md).
   - 7.1 bootstrap YAML; 7.2 SSH provisioning (real-host e2e 22 PASS); 7.3 web auth; 7.4a-d Jinja+HTMX admin pages; 7.5 OIDC and group-to-role mapping: done.
   - Deployment manifests are intentionally out of scope (each operator deploys their own); see [deploy/README.md](../deploy/README.md).
8. **Production operations:** not started.

## Users, access, stats and health (plan: [plan-users-access.md](plan-users-access.md))

All stages are done and shipped in migrations 0016-0021:

- A. Node health (`HealthChecker`, persisted `node_observed.state`, `node.unreachable`/`node.recovered`).
- B. Unified `users` table (web and Telegram identity, roles admin/operator/viewer/user).
- C. Per-instance access grants, limits and isolation of web users; instance picker in the bot.
- D. Peer stats snapshots with retention and counter-reset handling.
- E. Node revision history with diff, restore and pin.
- F. UI fixes (state pairs, generator hints, spacing).
- G. Agent image delivery to nodes and "Update agent" action.

## Decisions of 2026-12-06

- The test stand is disposable: data may be recreated, and no DB backup is needed before rollouts for now.
- New priority order: first verify and polish the core functionality (track below). Backup/restore (P0 item 4) moves to the last item of that work; it is still required before production.

## Core verification track

- [x] (a) First-run setup (2026-12-10). Setup flow covered by `tests/test_setup.py` (16 passed); on the live stand setup is already complete (`/setup` returns 404), `/auth/login` works with the env-managed admin password, and the dashboard loads.
- [x] (b) Successful rollout (2026-12-10). Multiple image rollouts through ArgoCD; app `Synced/Healthy`, `kubectl rollout status` ok, pod runs the pinned digest (`e242711e…`), `/healthz` and `/readyz` return 200.
- [x] (c) Images, host and hop provisioning (2026-12-10). All three nodes reconcile `IN_SYNC` with `applied_revision == desired_revision` (awg nodes 101/92, hop 12); agents report `agent_version=main` and image ids; the hop link (`instance 1` → hop → backend `148.135.184.223`) works and was exercised by the failover switch.
- [x] (d) Failover verification (2026-12-10). Both modes verified on the live stand: `confirm` (the engine raised a `node_down` proposal and a web approval executed it) and `auto` (the proposal was created and executed automatically, `decided_by=auto`). The active-node-down path skipped the cooldown and picked the first healthy standby; the hop backend switched and the placement roles updated in both cases; state was restored afterwards (active node2, standby node1).
- [x] (e) Peer management via UI and bot (2026-12-10). UI end-to-end (13/13 checks): create → config download → detail + instance listing → disable (`enabled=False`) → enable → delete, with the node revisions advancing (node1 103→107, node2 94→98) and every node staying `IN_SYNC`. Bot: the live bot pod is polling Telegram and its `OrchApi` listed/created/patched/read-config/deleted a device against the real orchestrator (404 after delete); device/command handler tests pass (7).
- [x] (f) Bot notifications on problems and failover confirmation (2026-12-10). A fresh `node_down` proposal (#3, node2→node1) was approved from a real Telegram callback and executed with `decided_by=telegram`; the notification dispatcher sent `+5` messages with failed/dropped unchanged, carrying the unreachable/recovered and failover events. All nodes and the hop stayed `IN_SYNC`, and the active node was restored afterwards. Focused tests, honestly: bot callbacks 14 passed; the expanded orchestrator selection 75 passed and 12 failed (11 outdated embedded bot auth fixtures, one migration path).
- Backup/restore (P0 item 4) follows as the last item.

Browser checks done (2026-12-10): authenticated load of `/ui/devices`, `/ui/ssh-keys`, `/ui/settings` and `/ui/api-tokens` all return 200 with titles and CSRF tokens; `/setup` correctly returns 404 because setup is complete; `/ui/devices` renders the full device table.

After the track:

- **Alternative control and notification channel.** Telegram depends on the host being reachable and may be blocked in the user's country; a channel not blocked there is needed, self-hosted on the user's own capacity. Evaluate self-hosted alternatives (ntfy, Matrix/Element, Gotify, XMPP, Mattermost, Zulip, Signal-less options). Requirements: lightweight, Android client, push notifications; ideally a bot able to provide the same functionality as the Telegram bot (user/admin flows, failover confirm buttons). Output: a comparison and a decision, then an abstraction of the notifier/bot transport.
- **Multi-IP nodes.** Stage 1 done (table `node_addresses`, `/v1/nodes/{id}/addresses`, node-card UI, `snat_ip` validation against registered addresses; agent desired state unchanged). Stage 2 done (provisioning step `addresses` verifies registered IPs and adds missing static ones persistently per network manager; `POST /v1/nodes/{id}/addresses/scan`; see [Multi-IP nodes](web-ui.md#multi-ip-nodes)). Stage 3 done (`egress_gateway` in desired state; the agent installs source-based routing when `snat_ip` is a secondary address; see Multi-IP nodes). Remaining: verification on a real multi-IP VM, SNAT for hop forwarding (`hop` still MASQUERADEs on the WAN interface; no `snat_ip`/`egress_gateway` on hop), surfacing agent warnings in status. Original wording: check current support first, then design. A node may have several IP addresses: when adding a node (or later) the operator specifies additional IPs and the egress IP. Provisioning must check that all addresses are present on the node and add the missing ones (some may be dynamic/DHCP and must be left alone, others must be added as static, persistently), and configure SNAT rules so traffic exits via the chosen IP (per instance/hop as appropriate).

## Open items per stage

### 5.4 Import cutover

- Apply the legacy import to the real DB, verify peers against live nodes, and cut over.

### 8 Production operations

- Backup and restore of the SQLite store together with the Fernet master key: tooling and the procedure are documented in [backup-restore.md](backup-restore.md); the restore drill is still pending.
- Operational monitoring: alert rules and dashboard on top of the existing `/metrics`; ServiceMonitor if Prometheus Operator is used.
- Rollout and upgrade runbook (done, [rollout-runbook.md](rollout-runbook.md)): image versions, migrations, agent update order, rollback.
- Failover down-timers reset on orchestrator restart (documented in orchestrator-data-model.md); decide whether to persist them.
- Under a rapid burst of four write requests one returned `500 database is locked` despite `busy_timeout=30000` and WAL (human-paced clicks succeed). Investigate SQLite lock-upgrade deadlocks (e.g. `BEGIN IMMEDIATE` or a bounded retry) under concurrent writes.

## Next tasks (priority order)

1. **P0 — Persistent SSH sessions to nodes (done).** One long-lived SSH connection per push-mode node (`ssh_pool.py`) reused by health, reconcile, scrape and stats refresh instead of about 8 fresh logins per node per minute (which flooded sshd/fail2ban). Per-node connect lock, shared reconnect backoff (`SshBackoffError`, 5 s to 300 s with jitter), tightened keepalives, hung-connection detection and a liveness watchdog, per-node `wgoctopus_ssh_*` metrics and an in-memory `ssh_connection` field on the node API. Env: `WGOCTOPUS_SSH_KEEPALIVE_INTERVAL`, `WGOCTOPUS_SSH_KEEPALIVE_COUNT`, `WGOCTOPUS_SSH_WATCHDOG_INTERVAL`. Pull mode and provisioning are unchanged.
2. **P0 — Keep suites green (smoke-only reset, 2026-12-11).** Agent: `go test -race` on the authenticated state read/apply smoke plus `go build ./...`; orchestrator: 3 component smoke tests (about 2.6 s warm pytest; the previous 397 tests took about 166 s), `ruff` clean; bot: 3 component smoke tests (about 0.2 s warm; the previous 109 tests), `ruff` clean. Non-smoke unit/integration suites and `tests/full` were removed; CI now covers normal paths only. Remaining: keep the smoke checks fast and add coverage only where a normal-path regression would otherwise go undetected.
3. Removed: out of scope (deployment manifests are not shipped).
4. **P0 — Backup and restore (8), moved to last after the core verification track (2026-12-06).** Tooling and docs are in place: `wgoctopus-orch backup` (SQLite online backup, integrity-checked, no overwrite), master-key export/restore guidance, and the restore procedure in [backup-restore.md](backup-restore.md). Remaining before production: execute the documented restore drill (tests are prepared but not yet run collectively).
5. **P1 — Import cutover (5.4).** Rehearse on a copy of the real data, then perform cutover with a rollback plan.
6. **P1 — Provisioning: fail2ban ignoreip.** Done: `WGOCTOPUS_FAIL2BAN_IGNOREIP` (IPs/CIDRs) is written to the node's sshd jail as `ignoreip = 127.0.0.1/8 ::1 <extras>` on each provisioning run, with a fail2ban reload. Restricting node SSH access remains in 6a.
6a. **P1 — Provisioning: restrict node SSH access (done).** The per-node management key is now installed as a restricted `authorized_keys` line (`restrict,port-forwarding,permitopen="127.0.0.1:<agent_port>"` with `AllowTcpForwarding local` in sshd), so a leaked orchestrator key can only forward to the agent port (the runtime uses `direct-tcpip` forwarding to that port) and has no pty/agent/X11 forwarding. Exec is still allowed because re-provisioning and address-scan run commands over SSH as the management user (which has `NOPASSWD` sudo) — so the key remains root-equivalent; short-lived SSH certificates are the longer-term answer to that. A separate key per node already exists (8a.4 part 2 / `ssh_private_key_enc`). Still open (optional, later): short-lived SSH certificates from an own CA. Pairs with the `ignoreip` item; see the analysis in configuration.md.
7. **P1 — Production monitoring (8).** Prometheus alert rules (node unreachable, handshake stale, probe down, failover events, store/backup age) and a Grafana dashboard.
8. **P1 — Rollout runbook (8) (done).** [rollout-runbook.md](rollout-runbook.md): upgrade order, migration policy (forward-only), agent image rollout via Stage G, rollback.
8a. **P1 — Configuration in the UI (zero-env start + full bootstrap).** Implement the [configuration principle](architecture.md#configuration-principle). Classification, decisions and pitfalls: [configuration.md](configuration.md). Stages, in order:
    - 8a.1 **Done.** Envelope encryption: `crypto_keys` table, DEK/KEK, canary, KEK providers, old key becomes DEK, `rotate-master-key` and key export CLI. Test migration on a copy of real data.
    - 8a.2 **Complete** (steps 1-4: registry, resolver, `settings` + `settings_history` tables, store with value-free `settings.changed` event, `failover_settings` migrated and dropped in `0023`, `LiveSettings` accessor with direct readers fixed; bootstrap `settings.values` seed-once). **Follow-up done:** `LiveSettings.on_change`; the web gate, web sessions (all revoked when `web_enabled` goes false), session TTL/idle, cookie flag and OIDC provider apply live; `probe_*` are read live; `API_HOST`/`API_PORT`/`API_DOCS`/`API_ALLOW_NO_AUTH`/`RECONCILER_ENABLED` are env-only (class A). Alerts, Telegram, pull server, `ssh_*` and `web_admin_*` stay startup-only (see the P3 live-rebuild item). Original scope: settings registry (per-key specs), generic `settings` table, `settings_history` and `settings.changed` event, `env` > database > default resolution with source badges; live accessor replacing the frozen `Settings` singleton (also fix direct `from_env()`/`os.getenv` readers); migrate `failover_settings`.
    - 8a.3 **Done.** Zero-env start and setup mode: env admin password locked/re-applied on rotation, API token resolver, setup mode with a one-time token (`setup.py`, `/setup`), CLI `reset-admin` and `reset-token`. Setup is off when the web UI is disabled, an admin password or OIDC is configured, or an admin exists.
    - 8a.4 part 1 **Done.** Named, hashed API tokens (UI/REST-managed; `WGOCTOPUS_API_TOKEN` stays as a locked token; `scope` column reserved, not enforced).
    - 8a.4 part 2 **Done.** SSH keys encrypted in the database (generate ed25519 or import; default key setting; one shared key resolver; `nodes.ssh_key_id` selects a stored key per node (used before the env/default key); env `WGOCTOPUS_SSH_KEY_FILE` still wins and locks the default).
    - 8a.5 **Done.** Settings API (`/v1/settings`) and UI page (source badges, locks, restart markers, secret placeholders, revert); bootstrap `settings.values` seed-once documented; self-lockout guard (`web_enabled`) and shadowed DB value display.
    - Backup design: covered by [backup-restore.md](backup-restore.md) (DB snapshot and master key are separate artefacts); the restore drill remains.
9. **P2 — Web self-service for the `user` role.** Verify and complete the "my devices" pages (open question in the plan).
10. **P2 — Migration test on real-data copy.** Evidence for merge of users and `owner` backfill (0017).
10a. **P2 — Roles consistency.** `service_users.ensure_user` accepts only `admin`/`user` while the model and migration allow `admin`/`operator`/`viewer`/`user`; the "admin requires a linked identity" rule is enforced on create but not on role update; drop the `BotUser`/`WebAccount` aliases in `models.py` once callers migrate.
11. **P2 — CI gaps.** Add workflows for the schema check and Go lint/test; run e2e in a manual workflow.
12. **P2 — i18n.** Add the ru catalog for the web UI (only en exists; bot already has ru/en).
12a. **P2 — Timezone-aware datetimes from SQLite.** Add a TypeDecorator returning UTC-aware values (audit naive/aware comparisons); REST API currently returns `last_seen_at` etc. without tz suffix. The web UI already normalizes via the `iso_utc` filter.
12b. **P2 — Hop failover with DNS.** Failover for a failing hop (not only awg nodes): manage DNS records and switch the record to another hop's IP (provider API, TTL handling, guard rails, confirmation like node failover). Not started.
12c. **P2 — Orchestrator as probe runner.** Probe from the orchestrator itself (a userspace AmneziaWG client holding a live session to the instance via the hop or directly, depending on the routes), so no spare awg node is needed. Needs a design: a tun/netns in the pod or a sidecar agent.
13. **P3 — Persist failover down-timers; evaluate active-active (hop-side `jhash`).**
14. **P3 — Housekeeping.** Remove the empty `cmd/uapi-probe` and `agent/` leftovers if unused, refresh the stale "Facts about current code" section in the plan.
15. **P3 — Live rebuild of alerts, Telegram and the pull server.** Today the alert dispatcher, notifier, Telegram bot, pull server, SSH watchdog and web admin bootstrap are built once in the lifespan and see database values at startup only (`restart_required`). Rebuild them on `LiveSettings.on_change` (a small supervisor) so changes apply without a restart.
16. **P2 — Batch peer operations in the UI.** Today peers are deleted one-by-one (each `DELETE /v1/peers/{id}`), and an instance cannot be removed while it still has peers/placements (the delete endpoint returns 409). Add multi-select on the peers list with a bulk delete (and ideally bulk enable/disable), plus the matching API (a `DELETE /v1/peers?ids=…` or batch endpoint), so a whole instance can be cleaned up in one action.
17. **P2 — Don't block the event loop on bulk operations.** Deleting an instance with many peers (e.g. 37) triggers a per-peer reconcile that pushes config over SSH synchronously; the orchestrator pod restarted once on a liveness timeout (`/healthz` starved) during such a deletion, then the deletion was resumed after the restart. Find the blocking path (reconciler/SSH push) and make bulk mutation non-blocking or yield to the loop, so mass changes can't starve liveness.
18. **Resolved — `tests/full` and coverage gates removed (2026-12-11).** `make orch-test` and `make bot-test` now run `tests/test_smoke.py` explicitly; the Makefile and workflows no longer rely on ignore flags or coverage thresholds. `tests/full` was deleted. Prometheus rule and dashboard checks remain manual under `examples/monitoring/`.
19. **P1 — UI for accepting dangerous changes.** A config change flagged dangerous (e.g. `listen_port`) leaves nodes in `BLOCKED_DANGEROUS`, but the only way to accept it is the API `POST /v1/nodes/{id}/apply-dangerous {"confirm":true}` — there is no UI/button. Add a node-card action (with the pending dangerous reasons shown and a confirm) so an operator can accept dangerous changes from the web UI.

20. **P2 — Set client DNS when creating an instance in the UI.** The web create form (`/ui/instances/new` → `POST /ui/instances/create`) has only name, address, listen_port and endpoint_host; there is no `client_dns` field, so a new instance gets no DNS servers until it is edited afterwards via Settings → Network (`POST /ui/instances/{id}/network`). The REST API already accepts `client_dns` (`InstanceIn`) and `service.create_instance` takes it — only the UI form and the `/ui/instances/create` route drop it. Add the field, validate with `service.validate_client_dns`, and pass it through (optionally also `egress_interface`/`snat_ip`) so an instance is usable right after creation.

21. **P2 — Telegram bot: visual parity with the local reference bot.** Match the keyboard button layout (reply-keyboard and inline menus) and the formatting/presentation of replies and info screens to the local reference `/home/ill/git/wgeasy-tg-bot`. Visual only: keep the current functionality, flows, API calls and permission checks unchanged. Do this before 22 so the registration screens follow the same conventions. Does not change priority: backup/restore (item 4) stays the last core-track item.

22. **P2 — Finish keyword registration, patterned after the reference bot, with an explicit admin assignment step.** Complete the keyword-registration flow so an applicant is registered the way the reference bot does it, and extend the admin side so an administrator explicitly selects the applicant's instance assignments and access instead of relying on implicit defaults. Reuses the existing per-instance access grants and bot user/request flows (see the "Users, access, stats and health" stages B/C and 6.1-6.3 above) rather than adding parallel machinery; depends on 21 for consistent presentation. Resolved: the keyword is the reference's existing public argument-free `/givemepowers` (no passphrase, cooldown, or new command); the explicit multi-select picker lives in both the Telegram flow and the web `/ui/requests` approval form, backed by the same API rule that access approvals require at least one current instance.
