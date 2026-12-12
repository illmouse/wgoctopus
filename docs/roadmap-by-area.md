# Roadmap by Application Area

Status as of 2026-12-06 (percentages and time estimates are rough judgement, not measured). This document breaks down the roadmap by functional area rather than chronological stages.

> **Current UI progress (2026-12-12):** use the dated [handoff](handoff-2026-12-12.md) and [Tabler workflow](tabler-frontend-workflow.md) for completed Dashboard, Requests, Profile, Settings, shared table-consistency work, and Tabler rollout. Percentages below are the older 2026-12-06 estimate, not a current completion measure; this update does not close unrelated backlog.

Legend: ✅ Done | ⏳ In Progress | 🔲 Not Started | ⚠️ Needs Work

---

## 1. Agent (Go)

| Feature | Status | Notes |
|---------|--------|-------|
| UAPI manager (reconcile apply/diff) | ✅ | Done |
| Hop forwarder (nftables, routing) | ✅ | Done |
| Keeper (amneziawg-go v3.1) | ✅ | Done |
| Pull mode client (reverse SSH tunnel) | ✅ | Done, e2e verified |
| Metrics endpoint | ✅ | Prometheus `/metrics` |
| Docker image | ✅ | Based on amneziawg-go v3.1 |
| Agent updates from orchestrator | ✅ | Stage G (image delivery) |

**Summary:** Agent is feature-complete and production-ready.

---

## 2. Core Orchestrator

### 2.1 Data Model & Storage

| Feature | Status | Notes |
|---------|--------|-------|
| SQLite schema (nodes, instances, peers, hops, probes) | ✅ | 28 migrations, 0001-0028 |
| Envelope encryption (KEK/DEK) | ✅ | 8a.1: `crypto_keys`, `keystore.py` |
| Master key rotation | ✅ | `rotate-master-key` CLI |
| Settings registry & storage | ✅ | 8a.2: `settings`, `settings_history` tables |
| Live settings accessor | ✅ | 8a.2 follow-up: `settings_live.py` |
| Unified users (web + Telegram) | ✅ | Stage B, migration 0017 |
| Roles (admin/operator/viewer/user) | ✅ | Stage B |
| Per-instance access grants | ✅ | Stage C |
| Node health tracking | ✅ | Stage A: `node_observed.state` |
| Peer stats snapshots | ✅ | Stage D: retention, counter-reset handling |
| Node revision history | ✅ | Stage E: diff, restore, pin |
| Backup/restore tooling | ⚠️ | Tooling/docs in `docs/backup-restore.md`; restore drill pending |
| Backup design for settings | 🔲 | Open question in 8a.5 |

**Summary:** Data model complete. Backup/restore tooling exists; the restore drill is the main P0 gap.

### 2.2 Reconciler & Transport

| Feature | Status | Notes |
|---------|--------|-------|
| SSH push transport | ✅ | Done |
| SSH pull mode (reverse tunnel) | ✅ | Done, e2e verified |
| Persistent SSH connection pool | ✅ | P0 item 1: `ssh_pool.py` |
| Reconciler loop | ✅ | Done |
| Renderer (WireGuard config) | ✅ | Done, supports AmneziaWG 3.x params |
| Health checker | ✅ | Stage A |
| Stats scraper | ✅ | Stage D |
| SSH keys in database | ✅ | 8a.4 part 2: `ssh_keys` table, migration 0025 |
| Per-node SSH keys | ✅ | P1 item 6a: `restrict,port-forwarding,permitopen="127.0.0.1:<agent_port>"` `authorized_keys` |

**Summary:** Core reconcile/transport done. Per-node SSH keys are restricted (security hardening).

### 2.3 Parameter Generation

| Feature | Status | Notes |
|---------|--------|-------|
| Jc, Jmin, Jmax | ✅ | From Any-Tech-ARCHITECT (MIT) |
| S1-S4 | ✅ | Done |
| H1-H4 (ranged) | ✅ | Done |
| I1-I5 CPS profiles | ✅ | Done |
| 3.x fields | ✅ | Done |

**Summary:** Complete. 1.0/1.5 intentionally unsupported.

---

## 3. REST API

| Feature | Status | Notes |
|---------|--------|-------|
| `/v1/nodes` | ✅ | CRUD + actions (provision, reconcile, update-agent) |
| `/v1/instances` | ✅ | CRUD + generate config |
| `/v1/peers` | ✅ | CRUD |
| `/v1/hops` | ✅ | CRUD + reconcile |
| `/v1/probes` | ✅ | CRUD + delivery |
| `/v1/failover/*` | ✅ | Proposals, decisions, history |
| `/v1/users` | ✅ | CRUD (web + Telegram) |
| `/v1/api-tokens` | ✅ | 8a.4 part 1: named tokens |
| `/v1/ssh-keys` | ✅ | 8a.4 part 2: generate, import, delete |
| `/v1/settings` | ✅ | 8a.5: GET/PUT/DELETE with source badges |
| `/metrics` (Prometheus) | ✅ | Orchestrator metrics |
| OpenAPI docs | ✅ | FastAPI auto-generated |
| Token-based auth | ✅ | Bearer or env `WGOCTOPUS_API_TOKEN` |
| No-auth mode (dev) | ✅ | `WGOCTOPUS_API_ALLOW_NO_AUTH=1` |

**Summary:** API is 97% complete.

---

## 4. Web UI

### 4.1 Authentication & Access

| Feature | Status | Notes |
|---------|--------|-------|
| Local auth (password hash) | ✅ | scrypt hashing |
| Session cookies | ✅ | TTL, idle timeout |
| OIDC SSO | ✅ | 7.5: group-to-role mapping |
| CSRF protection | ✅ | Per-session token |
| Setup mode (first-run) | ✅ | 8a.3: one-time token, `/setup` |
| Zero-env start | ✅ | 8a.3: works without env vars |
| Role-based pages | ✅ | admin/operator/viewer/user |
| Instance-scoped access | ✅ | Stage C: per-user grants |
| Self-service "my devices" | ⚠️ | P2 item 9: verify/complete |

**Summary:** Auth is production-ready. User self-service needs verification.

### 4.2 Admin Pages

| Feature | Status | Notes |
|---------|--------|-------|
| Dashboard | ✅ | Orchestrator health, pending decisions, instance and node status |
| Nodes list & detail | ✅ | Actions: provision, reconcile, update-agent |
| Instances list & detail | ✅ | Peer management, QR codes |
| Peers list | ✅ | Stats, last handshake |
| Hops management | ✅ | CRUD + reconcile |
| Probes management | ✅ | CRUD + status |
| Failover proposals | ✅ | Approve/deny UI |
| Users management | ✅ | CRUD, role changes |
| Bootstrap YAML upload | ✅ | 7.1: seed instances/nodes |
| SSH provisioning | ✅ | 7.2: e2e verified |
| API tokens page | ✅ | 8a.4 part 1: `/ui/api-tokens` |
| SSH keys page | ✅ | 8a.4 part 2: `/ui/ssh-keys` |
| Settings page | ✅ | 8a.5: `/ui/settings` |
| Revision history | ✅ | Stage E: diff, restore, pin |
| i18n (en) | ✅ | English catalog complete |
| i18n (ru) | 🔲 | P2 item 12: Russian catalog missing |

**Summary:** Admin UI is 93% complete. Russian i18n remains.

### 4.3 UI Framework

| Feature | Status | Notes |
|---------|--------|-------|
| Tabler CSS framework | ✅ | Done |
| Jinja2 templates | ✅ | Done |
| HTMX (dynamic updates) | ✅ | Done |
| QR code generation | ✅ | For instance configs |
| Responsive layout | ✅ | Mobile-friendly |

**Summary:** UI framework solid.

---

## 5. Hop Orchestration

| Feature | Status | Notes |
|---------|--------|-------|
| Hop CRUD | ✅ | REST + UI |
| nftables rules generation | ✅ | Agent applies via reconciler |
| Hop reconcile | ✅ | SSH push/pull |
| e2e verification | ✅ | `make e2e-orch-hop` (21 PASS) |

**Summary:** Complete and verified on real hosts.

---

## 6. Synthetic Probes

| Feature | Status | Notes |
|---------|--------|-------|
| Probe CRUD | ✅ | REST + UI |
| Hidden system peers | ✅ | Not visible to users |
| Probe delivery & scrape | ✅ | Via agent `/metrics` |
| Status evaluation | ✅ | Up/down detection |
| Metrics | ✅ | Prometheus counters |
| Transition events | ✅ | Probe up/down logged |
| e2e verification | ✅ | `make e2e-orch-probe` (21 PASS) |

**Summary:** Complete and verified on real hosts.

---

## 7. Failover (Active/Standby)

| Feature | Status | Notes |
|---------|--------|-------|
| Failover engine | ✅ | 5.1a: scan, propose, execute |
| Proposal API | ✅ | 5.1b: lifecycle |
| Telegram confirmation | ✅ | 5.2: approve/deny buttons |
| History tracking | ✅ | Decisions logged |
| e2e verification | ✅ | `make e2e-orch-failover` (34 PASS) |
| Down-timer persistence | ⚠️ | P3 item 13: timers reset on restart |
| Active-active | 🔲 | P3: hop-side `jhash` only if needed |

**Summary:** Active/standby is production-ready. Active-active is P3.

---

## 8. Telegram Bot

| Feature | Status | Notes |
|---------|--------|-------|
| User flows (device requests) | ✅ | 6.3a: request, approve, generate config |
| Admin flows (approve/deny) | ✅ | 6.3b: in-chat buttons |
| Instance picker | ✅ | Stage C: per-user access |
| QR code delivery | ✅ | Photo message |
| Notifications (alerts) | ✅ | 4.4: flap suppression, rate limiting |
| Failover confirmation | ✅ | 5.2: approve/deny buttons |
| Users API | ✅ | 6.1: link Telegram ID to user |
| Legacy `users.db` import | ✅ | 6.2: migration tool |
| i18n (ru, en) | ✅ | Both catalogs done |

**Summary:** Telegram bot is feature-complete.

---

## 9. Node Provisioning

| Feature | Status | Notes |
|---------|--------|-------|
| SSH provisioning script | ✅ | 7.2: install agent, configure systemd |
| Bootstrap YAML | ✅ | 7.1: seed nodes/instances/peers |
| Agent image delivery | ✅ | Stage G: upload to nodes |
| "Update agent" action | ✅ | Stage G: REST + UI |
| fail2ban ignoreip | ✅ | P1 item 6: orchestrator IPs whitelisted |
| Restricted SSH keys | ✅ | P1 item 6a: `restrict,port-forwarding,permitopen` only (agent port) |
| SSH certificates | 🔲 | P1 item 6a: short-lived certs (later) |
| e2e verification | ✅ | `make e2e-orch` (22 PASS) |

**Summary:** Provisioning works. Restricted SSH keys done (security hardening); short-lived SSH certs remain (optional, later).

---

## 10. Configuration Management

| Feature | Status | Notes |
|---------|--------|-------|
| Envelope encryption (KEK/DEK) | ✅ | 8a.1: `crypto_keys`, master key rotation |
| Settings registry | ✅ | 8a.2: per-key specs (class A/B/C) |
| Settings storage | ✅ | 8a.2: `settings`, `settings_history` tables |
| Live accessor | ✅ | 8a.2: `settings_live.py` |
| Env > DB > default resolution | ✅ | 8a.2: source tracking |
| Zero-env start | ✅ | 8a.3: works without env vars |
| Setup mode | ✅ | 8a.3: one-time token |
| Admin password in DB | ✅ | 8a.3: env locks it |
| Named API tokens | ✅ | 8a.4 part 1: hashed, scoped (reserved) |
| SSH keys in DB | ✅ | 8a.4 part 2: encrypted, default key setting |
| Settings API | ✅ | 8a.5: GET/PUT/DELETE |
| Settings UI page | ✅ | 8a.5: source badges, locks, restart markers |
| Fuller bootstrap YAML | ✅ | 8a.5: `settings.values` seed-once |
| Self-lockout protection | ✅ | 8a.5: `web_enabled` guard (`would_lock_out`) |
| Shadowed DB value display | ✅ | 8a.5: `db_value_shadowed` flag (value hidden for secrets) |

**Summary:** Configuration infrastructure is 92% done. Settings backup design remains.

---

## 11. Operations & Production Readiness

### 11.1 Backup & Restore

| Feature | Status | Notes |
|---------|--------|-------|
| SQLite online backup | ✅ | `wgoctopus-orch backup` (online API, WAL, integrity check, no overwrite) |
| Master key backup | ✅ | `export-key` + separate-storage guidance |
| Restore procedure | ⚠️ | Documented in `docs/backup-restore.md`; drill pending |
| Settings backup design | 🔲 | 8a.5 open: settings about backup in settings |

**Summary:** Tooling and procedure are in place; execute the restore drill before production.

### 11.2 Monitoring

| Feature | Status | Notes |
|---------|--------|-------|
| Orchestrator `/metrics` | ✅ | Prometheus endpoint |
| Agent `/metrics` | ✅ | Per-node, scraped by orchestrator |
| SSH connection metrics | ✅ | `wgoctopus_ssh_*` |
| Alert rules | 🔲 | P1 item 7: node down, handshake stale, probe down, failover |
| Grafana dashboard | 🔲 | P1 item 7: overview + drill-down |
| ServiceMonitor (Prometheus Operator) | 🔲 | P1 item 7: optional |

**Summary:** Metrics exposed. Alert rules and dashboard are P1.

### 11.3 Rollout & Upgrades

| Feature | Status | Notes |
|---------|--------|-------|
| Migrations | ✅ | Alembic, 28 migrations (0001-0028) |
| Agent image delivery | ✅ | Stage G: REST + UI |
| Rollout runbook | ✅ | rollout-runbook.md: upgrade order, rollback |
| Migration policy | ✅ | rollout-runbook.md: forward-only, compatibility window |

**Summary:** Mechanics work. Runbook documentation is P1.

### 11.4 Data Migration

| Feature | Status | Notes |
|---------|--------|-------|
| Legacy instance import tooling | ✅ | 5.4a: JSON to DB |
| Import cutover to real DB | 🔲 | P1 item 5: rehearse, apply, verify |
| Migration test on real data | 🔲 | P2 item 10: users merge, owner backfill |

**Summary:** Tooling done. Cutover to production data is P1.

---

## 12. Testing & Quality

| Feature | Status | Notes |
|---------|--------|-------|
| Agent tests (Go) | ✅ | `go test -race` on the authenticated state read/apply smoke; `go build ./...` |
| Orchestrator tests | ✅ | 3 component smoke tests (~2.6 s warm; previous 397 tests/~166 s) |
| Bot tests | ✅ | 3 component smoke tests (~0.2 s warm; previous 109 tests) |
| Lint (ruff, go vet) | ✅ | Clean |
| e2e (orch, hop, probe, pull, failover) | ✅ | Real-host verification |
| CI workflows | 🔲 | P2 item 11: schema check, Go lint/test, e2e |

**Summary:** Smoke-only normal-path coverage; exhaustive component suites were removed. CI automation is P2.

---

## 13. Documentation

| Feature | Status | Notes |
|---------|--------|-------|
| Architecture docs | ✅ | `docs/architecture.md` |
| Data model | ✅ | `docs/orchestrator-data-model.md` |
| Configuration principle | ✅ | `docs/configuration.md` |
| Web UI design | ✅ | `docs/web-ui.md` |
| Dev setup | ✅ | `docs/dev.md` |
| Deployment guide | ⚠️ | `deploy/README.md` (intentionally minimal) |
| Rollout runbook | ✅ | rollout-runbook.md |
| Backup/restore procedure | ⚠️ | `docs/backup-restore.md`; restore drill pending |
| API reference | ✅ | OpenAPI auto-generated |

**Summary:** Internal docs excellent. Ops runbooks are gaps.

---

## Core Verification Track (decisions of 2026-12-06)

The test stand is disposable (no DB backup needed before rollouts for now). Verify core functionality first; backup/restore is last but still required before production.

- [ ] (a) First-run setup
- [ ] (b) Successful rollout
- [ ] (c) Images, host and hop provisioning
- [ ] (d) Failover verification
- [ ] (e) Peer management via UI and bot
- [ ] (f) Bot notifications on problems and failover confirmation
- [ ] Backup/restore drill (tooling/docs done; run before production)

Browser checks pending: `/setup`, `/ui/devices`, `/ui/ssh-keys`, `/ui/settings`, `/ui/api-tokens`.

After the track: alternative control and notification channel (self-hosted, not blocked where Telegram may be; compare, decide, then abstract the notifier/bot transport), and multi-IP nodes (check current support first, then design). Details in roadmap.md.

---

## Pre-Release Checklist

### Must-Have (Blockers)

1. 🔲 **Core verification track** (see above)
2. ✅ **Settings API/UI** (8a.5) — done; browser check pending
3. 🔲 **Import cutover to real DB** (P1 item 5)
4. ✅ **Rollout runbook** (P1 item 8) — rollout-runbook.md
5. ⚠️ **Backup/restore tooling & docs** (P0 item 4) — implemented in `docs/backup-restore.md`; restore drill moved to the verification track

### Should-Have (High Priority)

5. 🔲 **Restricted SSH keys per node** (P1 item 6a)
6. 🔲 **Alert rules + Grafana dashboard** (P1 item 7)
7. 🔲 **Russian i18n for web UI** (P2 item 12)
8. ⚠️ **User self-service verification** (P2 item 9)

### Nice-to-Have (Can defer)

9. 🔲 **CI workflows** (P2 item 11)
10. 🔲 **Timezone-aware datetimes** (P2 item 12a)
11. 🔲 **Roles consistency fix** (P2 item 10a)
12. 🔲 **Migration test on real data** (P2 item 10)

---

## Summary by Area

| Area | Completeness | Blockers |
|------|--------------|----------|
| Agent | 100% | None |
| Core Orchestrator | 95% | Backup/restore drill |
| REST API | 95% | Settings API |
| Web UI | 90% | Settings page, ru i18n |
| Hop Orchestration | 100% | None |
| Synthetic Probes | 100% | None |
| Failover | 95% | None (active-active is P3) |
| Telegram Bot | 100% | None |
| Node Provisioning | 90% | Restricted SSH keys (security) |
| Configuration Mgmt | 85% | Settings API/UI |
| Operations | 35% | Restore drill, monitoring, runbook |
| Testing | 95% | CI automation |
| Documentation | 85% | Ops runbooks |

**Overall: ~85% complete.** Main gaps are in **Operations** (backup/restore, monitoring, runbook) and **Configuration UI** (8a.5).

---

## Recommended Pre-Release Sequence (historical estimate; review before reuse)

1. **Core verification track** — first-run setup, rollout, provisioning, failover, peer management, bot notifications
2. **Import cutover** (1 day) — migrate production data
3. ✅ **Rollout runbook** (done) — rollout-runbook.md
4. **Backup/restore tooling** (2-3 days) — P0 blocker, moved last of the core work (2026-12-06)
5. **Restricted SSH keys** (1-2 days) — security hardening
6. **Alert rules + dashboard** (1-2 days) — operational visibility
7. **Russian i18n** (1 day) — user-facing polish
8. **User self-service verification** (half day) — test existing code
9. **Alternative control/notification channel; multi-IP nodes** — after the verification track

**Estimated time to pre-release: 10-14 days** (assuming focused work, no blockers).
