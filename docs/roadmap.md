# Roadmap

The data plane must remain independent of orchestrator availability. Back up the orchestrator store; node backups are not required. Active-active would use hop-side nftables `jhash` selection by client source IP.

Last assessment: 2026-12-02. Status: feature-complete for local/staging use; **not yet production-ready** (k3s assets, backup/restore and rollout procedures are open, see Stages 7.6 and 8).

## Resume here (handoff for a new session)

- Baseline at the assessment commit: all suites green (see Next tasks, item 1). Working tree was clean after the commit.
- Next step: pick up **P0 item 2** (make `deploy/k3s` deployable), then **P0 item 3** (backup and restore). The concrete defects are listed under "7.6 k3s deployment assets (partial)" below.
- How to verify: `make agent-test`, `make orch-test` (about 6 minutes), `make orch-lint`, `make bot-test`, `make bot-lint`; run them sequentially. The e2e targets need a real host (`HOST=root@host`).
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
| k3s deployment assets (7.6) | Partial: manifests exist but are not deployable as written |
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
   - 7.6 k3s deployment assets and documented setup: **partial** (see below).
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

## Open items per stage

### 7.6 k3s deployment assets (partial)

- `deploy/k3s/orchestrator.yaml` uses a placeholder image (`ghcr.io/example/...`).
- Required env is not set: `WGOCTOPUS_MASTER_KEY(_FILE)`, SSH key and known hosts, `PULL_LISTEN`, OIDC, `WEB_COOKIE_SECURE`.
- Service listens on 8080 while `deploy/README.md` and `bot.yaml` assume port 80 (`ORCH_URL`, `port-forward svc/wgoctopus 8080:80`).
- Orchestrator and bot secrets are created with independent random `WGOCTOPUS_API_TOKEN` values, so the bot cannot authenticate; use a single shared token.
- No ingress/TLS, no `securityContext`, resource limits or NetworkPolicy on the orchestrator; no kustomization.
- `BOT_INSTANCE` TODO in `bot.yaml`.

### 5.4 Import cutover

- Apply the legacy import to the real DB, verify peers against live nodes, and cut over.

### 8 Production operations

- Backup and restore of the SQLite store together with the Fernet master key (neither is documented today); restore drill.
- Operational monitoring: alert rules and dashboard on top of the existing `/metrics`; ServiceMonitor if Prometheus Operator is used.
- Rollout and upgrade runbook (image versions, migrations, agent update order, rollback).
- Failover down-timers reset on orchestrator restart (documented in orchestrator-data-model.md); decide whether to persist them.

## Next tasks (priority order)

1. **P0 — Keep suites green (baseline 2026-12-02).** Agent (`go test -race`) all pass; orchestrator 531 tests, 91% coverage (floor 85%), `ruff` clean; bot 98 tests, 93% coverage. One orchestrator test was red because it read private `Fernet` fields (broken by the Rust-backed `cryptography`); fixed by passing the key through a `master_key` fixture. Remaining: `make bot-lint`, `orch-test` takes about 6 minutes (consider `pytest-xdist` or splitting), and `webui.py` has the lowest coverage (76%).
2. **P0 — Make `deploy/k3s` deployable (7.6).** Fix port/token/env mismatches above, real image references (GHCR), master key and SSH secrets, hardening, optional ingress. Validate on a real k3s with `kubectl apply --dry-run=server` and a smoke run.
3. **P0 — Backup and restore (8).** Backup CronJob (SQLite online backup + master key handling), restore procedure doc, and a tested restore drill.
4. **P1 — Import cutover (5.4).** Rehearse on a copy of the real data, then perform cutover with a rollback plan.
5. **P1 — Production monitoring (8).** Prometheus alert rules (node unreachable, handshake stale, probe down, failover events, store/backup age) and a Grafana dashboard.
6. **P1 — Rollout runbook (8).** Upgrade order, migration policy, agent image rollout via Stage G, rollback.
7. **P2 — Web self-service for the `user` role.** Verify and complete the "my devices" pages (open question in the plan).
8. **P2 — Migration test on real-data copy.** Evidence for merge of users and `owner` backfill (0017).
8a. **P2 — Roles consistency.** `service_users.ensure_user` accepts only `admin`/`user` while the model and migration allow `admin`/`operator`/`viewer`/`user`; the "admin requires a linked identity" rule is enforced on create but not on role update; drop the `BotUser`/`WebAccount` aliases in `models.py` once callers migrate.
9. **P2 — CI gaps.** Add workflows for the schema check and Go lint/test; run e2e in a manual workflow.
10. **P2 — i18n.** Add the ru catalog for the web UI (only en exists; bot already has ru/en).
11. **P3 — Persist failover down-timers; evaluate active-active (hop-side `jhash`).**
12. **P3 — Housekeeping.** Remove the empty `cmd/uapi-probe` and `agent/` leftovers if unused, refresh the stale "Facts about current code" section in the plan.
