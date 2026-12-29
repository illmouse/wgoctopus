# Configuration

## Observation-only reconciliation

Set `WGOCTOPUS_RECONCILE_OBSERVATION_ONLY=true` to opt in at startup. The reconciler reads agent state and metrics, including for pinned nodes, without applying desired state or publishing bind acknowledgements. It reports `DRIFT` when the observed revision differs from the desired revision or a known applied checksum changes; `OBSERVED` means no such difference was detected, not that runtime state is verified or in sync. State and outcome metrics are memory-only and reset on restart. A missing baseline cannot establish checksum drift.

Observations require a current verified SSH identity receipt for the node. Direct transport, SSH TOFU, a pull listener, and startup bootstrap apply conflict with this mode and prevent startup. Unverified or unavailable nodes remain `UNKNOWN`. Background provisioning, provisioning recovery, automatic SSH key rotation, failover evaluation and confirmation, probe evaluation, and reviewed execution through the reconciler are disabled. Agent metrics and local observation/statistics records may still be written. This is a reconciliation safeguard, not a global read-only API: some independent administrative configuration and maintenance operations remain available and must be controlled separately. Restart to change the mode. Startup resolves this setting after bootstrap seeding; environment values take precedence. If startup bootstrap seeds observation-only, startup fails because bootstrap apply conflicts with the mode. The seed has already been committed: disable startup bootstrap apply before restarting.


The rules are in [architecture.md](architecture.md#configuration-principle): everything is configurable in the UI; ENV values are shown but locked; BOOTSTRAP only seeds; precedence is `env` > database > default.

This page classifies the current settings (audit of 2026-12-02) and describes the planned implementation. **Status: partly implemented.** Steps 1 to 4 of the plan below (registry, storage, live accessor, bootstrap seeding) are done (roadmap 8a.2). Settings are still read once at startup, from ENV only, except the failover group, which already reads and writes the `settings` table. Settings are read through the live accessor; bootstrap `settings.values` seeds the database once.

## Classes

| Class | Meaning | UI behaviour |
| --- | --- | --- |
| **A. Env-only** | Needed before the database is usable. Cannot live in the database. | Read-only, badge `env (required at startup)`. |
| **B. Live** | Safe to change at runtime; consumers read the value at use time. | Editable unless supplied by ENV. Applies immediately. |
| **C. Restart** | Editable and stored, but consumers capture it in a constructor, task or listener. | Editable unless supplied by ENV. Marked "applies after restart" (later: re-create the component). |
| **S. Secret** | Token, password or key. | Never displayed: shows `set`/`not set` and source. Database copy is encrypted with the master key. |

## Classification

### A. Env-only

Decision (zero-env start): the set that cannot live in the database is only what is needed to find and open it. All of them have defaults, so none is required.

- `WGOCTOPUS_DATABASE_URL` (default: `sqlite:///./wgoctopus.db`, relative to the working directory), the data directory itself, `WGOCTOPUS_MASTER_KEY(_FILE)` (default: generated into a `0600` file in the data directory on first run), `WGOCTOPUS_SCHEMA_PATH`, `WGOCTOPUS_MIGRATIONS_PATH`, `WGOCTOPUS_ALEMBIC_CONFIG`, `WGOCTOPUS_AUTO_MIGRATE`, `WGOCTOPUS_BOOTSTRAP_FILE`, `WGOCTOPUS_BOOTSTRAP_APPLY`, plus `API_HOST`, `API_PORT`, `API_DOCS`, `API_ALLOW_NO_AUTH` and `RECONCILER_ENABLED` (registered as class A, never read from the database; see below).

`API_HOST` and `API_PORT` stay env-only: the server must bind before the database is read, so they cannot come from it. The image default listen address is `0.0.0.0:8080`, set by the Dockerfile environment (the code default outside the image is `127.0.0.1:8080`). `API_DOCS` (OpenAPI routes are fixed when the app is built), `API_ALLOW_NO_AUTH` (checked at construction) and `RECONCILER_ENABLED` also stay env-only. Moved out of class A by the zero-env decision (stored in the database, class C, ENV still overrides): `AGENT_IMAGE_STORE_DIR` and the API token. The API token becomes a set of named API tokens (hashed, created and revoked in the UI; `WGOCTOPUS_API_TOKEN` stays as a locked, always-valid token when set). See "Zero-env start" below.

### B. Live (easy: read through an accessor)

- Reconcile and health: `RECONCILE_INTERVAL`, `RECONCILE_CONCURRENCY`, `RECONCILE_MAX_BACKOFF`, `RECONCILE_BLOCKED_RECHECK`, `RECONCILE_NODE_TIMEOUT`, `HEALTH_INTERVAL`, `HEALTH_FAIL_THRESHOLD`, `AGENT_REQUEST_TIMEOUT`.
- Scrape, probe, retention: `SCRAPE_ENABLED`, `SCRAPE_TIMEOUT`, `STATS_RETENTION_DAYS`, `REVISION_HISTORY_KEEP`, `EVENTS_RETENTION_DAYS`, `PROBE_STALE_SECONDS`, `PROBE_GRACE_SECONDS` (the status tracker reads them on every evaluation), `METRICS_PUBLIC`.
- SSH: `SSH_CONNECT_TIMEOUT`, `SSH_TOFU`, `SSH_KNOWN_HOSTS`, `TRANSPORT`.
- Agent delivery: `AGENT_IMAGE`, `AGENT_DELIVERY_MODE`.
- Provisioning: `FAIL2BAN_IGNOREIP` (comma- or whitespace-separated IPs/CIDRs, IPv4/IPv6, default empty; validated at load). Written to the node's fail2ban `sshd` jail as `ignoreip = 127.0.0.1/8 ::1 <extras>` on every provisioning run, followed by a fail2ban reload. The orchestrator's own egress address is not known to the app (in k3s it is the cluster egress/NAT address), so the operator must set it.
- Web: `WEB_ENABLED` (checked per request; switching it off revokes every web session), `WEB_SESSION_TTL` (applies to new sessions), `WEB_SESSION_IDLE`, `WEB_COOKIE_SECURE`, the `OIDC_*` keys (the provider is rebuilt when any of them changes).
- Failover group: `FAILOVER_MODE`, `FAILOVER_DOWN_SECONDS`, `FAILOVER_PROPOSAL_TTL`, `FAILOVER_COOLDOWN`, `FAILOVER_EVAL_INTERVAL`. **Already implemented** (table `failover_settings`, locked when present in the environment); this is the template for the rest.

### C. Restart (stored and editable, applies after restart at first)

- SSH pool: `SSH_KEEPALIVE_INTERVAL`, `SSH_KEEPALIVE_COUNT`, `SSH_WATCHDOG_INTERVAL` (used at connect and task creation).
- Alerts: `ALERTS_ENABLED`, `ALERT_KINDS`, `ALERT_DELAY_SECONDS`, `ALERT_MAX_PER_MINUTE`, `ALERT_POLL_SECONDS`.
- Telegram: `TELEGRAM_CHAT_ID`, `TELEGRAM_API_BASE`, `TELEGRAM_BUTTONS`, `TELEGRAM_FAILOVER_BUTTONS`, `TELEGRAM_POLL_TIMEOUT`.
- Web sessions: `WEB_ENABLED`, `WEB_SESSION_TTL`, `WEB_SESSION_IDLE`.
- OIDC: `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_REDIRECT_URL`, `OIDC_SCOPES`, `OIDC_GROUPS_CLAIM`, `OIDC_USERNAME_CLAIM`, `OIDC_ROLE_MAP`.
- Pull server: `PULL_LISTEN`, `PULL_HOST_KEY_FILE`, `PULL_LOGIN_TIMEOUT` (the listener is bound at start).

### S. Secrets

`TELEGRAM_TOKEN`, `WEB_ADMIN_PASSWORD`, `OIDC_CLIENT_SECRET`, `SSH_KEY_FILE` / `SSH_KEY_PASSPHRASE_FILE` (paths; the key itself can also be stored encrypted in the database, see "SSH keys in the database"), `API_TOKEN`.

### Bot and agent

The bot (`BOT_TOKEN`, `ORCH_URL`, `ORCH_TOKEN`, `BOT_INSTANCE`, `ADMIN_USERNAMES`, `USERNAMES`, `DEFAULT_CONFIG_LIMIT`, `BOT_LOG_LEVEL`) and the Go agent (`WGOCTOPUS_LISTEN`, `_TOKEN`, `_STATE_DIR`, `_HOP_ENABLED`, `_PULL_*`) are separate processes with no database and no UI of their own. They stay ENV-only; this principle covers the orchestrator.

## Known inconsistencies to fix

- Fixed in 8a.3 (stage 1): the earlier claim that `WGOCTOPUS_WEB_ADMIN_PASSWORD` overwrote a UI-changed password at every start was wrong. The code only re-applied it when the existing account had `web_enabled` false, so a UI change survived a restart (regression test `tests/test_admin_password_env.py`). Semantics now: while the password (or its `_FILE`) is set, the admin account (`WEB_ADMIN_USERNAME`) is env-managed. It is created if missing; if it exists, the env password is re-applied at start only when it no longer matches the stored hash (rotation of the env value works; a matching hash is never rewritten), the account is re-enabled and forced to role admin when needed, and a WARNING `admin password re-applied from env` is logged with an audit event (no value). `PATCH /v1/web-accounts/{username}` and the UI refuse a password change for that account with 409 `password_locked_by_env`; other accounts and other fields are unaffected. With no env password the UI owns the password. A password set in the database through the settings store counts as set for this purpose.
- `api.py:~842` and `metrics.py:47` call `Settings.from_env()` directly and would ignore database values. `service.py:~229` reads `REVISION_HISTORY_KEEP` through `os.getenv`, duplicating `Settings`.
- Failover "locked" means "present in `os.environ`", with no source badge in the UI.
- Whether bootstrap rows edited in the UI are overwritten on restart is not fully traced in `bootstrap.py`; verify (this concerns entities, not settings).

## Planned implementation

1. **Registry. Implemented** (`settings_registry.py`). Per-key `Spec`s (key, type, default, parser, class A/B/C/S, group, restart, secret, env name, `*_FILE` name, derive) cover every field of `Settings`; the parsers and error messages are the former `from_env` code verbatim. `resolve()` / `build_settings(env, db_rows)` / `describe()` implement the resolution; `Settings.from_env()` is `build_settings(os.environ, {})`. The "auto" values (`alerts_enabled`, `telegram_buttons`, `telegram_failover_buttons`, `web_cookie_secure`) are derive functions computed on read from other resolved keys, never stored. Class A keys (`database_url`, `data_dir`, `master_key`, `schema_path`, `migrations_path`, `alembic_config`, `auto_migrate`, `bootstrap_file`, `bootstrap_apply`) never consult the database. A golden test compares the registry with a copy of the old `from_env` on a matrix of inputs.
2. **Storage. Implemented** (migration `0023_settings`, `settings_store.py`).
   - `settings(key PK, value JSON, encrypted, source 'db'|'bootstrap', updated_at, updated_by)`. Secret rows hold `{"enc": "<token>"}` with `encrypted = true` (envelope encryption, see below).
   - `settings_history(id, ts, key, old_value, new_value, changed, source, actor)`: old and new values of the last 500 changes per key. For secret keys only `changed = true` is recorded, with null old/new.
   - `set_value` / `delete_value` validate through the spec, reject env-locked keys (`Locked`) and class A keys (`NotEditable`), and write the row, the history row and one `settings.changed` event in the caller's transaction. The event data is `{key, actor}` only (plus `changed: true` for secrets); values are never in events. Non-secret old/new values live only in `settings_history`.
3. **Resolution.** `get(key)` returns value and source (`env`, `db`, `bootstrap`, `default`). A `*_FILE` variable counts as `env`. Bootstrap `settings:` values are seeded once (insert if absent), tagged `bootstrap` until edited. Resolution exists (`resolve`). **Bootstrap seeding implemented** (8a.2 step 4): `settings.values` maps registry keys to values; unknown keys, class A keys, invalid types/ranges and literal secrets are rejected when the file is validated (errors name the key). Secret keys accept only `{env: NAME}` or `{file: PATH}`; a missing variable or file fails the apply like any other bootstrap secret reference. Each key is inserted only if no row exists (`source='bootstrap'`, actor `bootstrap`, through `set_value`, so history and the value-free `settings.changed` event are written); existing rows (including UI/API edits, `source='db'`) are never overwritten, so a repeated apply is a no-op. Keys locked by the environment are skipped with a warning, secrets are skipped with a warning when no crypto is available, and a dry run writes nothing. After a real apply the live holder is reloaded once. Both the startup apply and the `bootstrap` CLI use this path (the CLI always has a crypto and prints warnings to stderr).
4. **Live access. Implemented** (`settings_live.py`, 8a.2 step 3). `LiveSettings` replaces the frozen `Settings` in `create_app` (`app.state.settings`). Any field reads as an attribute (`settings.reconcile_interval`), so consumers that read at use time see database changes without a restart. It also offers `get(key) -> Resolved(value, source, locked)`, `snapshot()`, `view()`/`describe()` (secrets only set/not set), `write()`/`delete()` (store call, validation of the whole rebuilt snapshot, then atomic swap; a combination that does not validate rolls the write back) and `reload()`. State is an immutable snapshot swapped by reference (lock-free reads; rebuilds and writes under one lock); `*_FILE` files are re-read on every rebuild. Before `attach_db` (called in lifespan right after the crypto is bound) it serves env plus defaults, exactly like the former `Settings.from_env()`. **Single-worker assumption:** the app runs `workers=1`; a change made by another process is not seen until the next reload.
   - Applies live: failover keys (loop reads the holder every tick), `metrics_public` (checked per request), `reconcile_*`, `health_*`, `scrape_*`, `stats_retention_days`, `revision_history_keep`, `events_retention_days`, `fail2ban_ignoreip`, and `key_rotation_interval` (the per-node SSH key rotation loop re-reads it every tick; 0 disables the loop). Keys that are read at use time but still flagged `restart_required` in the registry (`web_cookie_secure`, `agent_*`) are conservatively kept as restart until step 5 reviews them. `ssh_*` values are read when a connection is opened; a changed `ssh_key_file`, `ssh_key_passphrase_file`, `ssh_known_hosts` or `ssh_tofu` changes the pool fingerprint and reconnects on next use, while `ssh_connect_timeout` and keepalive values only affect new connections.
   - Also live (8a.2 follow-up): `web_enabled`, `web_session_ttl`, `web_session_idle`, `web_cookie_secure`, `oidc_*`, `probe_stale_seconds`, `probe_grace_seconds`. `LiveSettings.on_change(callback)` calls `callback(changed_keys)` after a snapshot swap that changed values (outside the lock; exceptions are logged and swallowed; not called for locked or no-op writes). The web routes, the web admin routes and the UI mount are always registered and gated per request: while `web_enabled` is false they return 404. When it flips from true to false, an `on_change` hook deletes every row of `web_sessions`; re-enabling does not resurrect them. The session TTL is stored in each session at creation, so a changed `web_session_ttl` affects new sessions only; the idle limit is checked per lookup. `app.state.oidc_get()` returns a provider cached by the tuple of `oidc_*` values, rebuilt on change (pending logins are lost) and `None` when OIDC is not fully configured.
   - `restart_required` (built once at startup from the values visible at that time): the alert and Telegram keys (dispatcher, notifier, bot), `pull_*`, `web_admin_username`/`web_admin_password`, `ssh_key_*`, `ssh_watchdog_interval` (the task is only started when it is positive at startup) and `agent_*`. Most of these components are built in the lifespan after `attach_db`, so a database value is applied at the next start. Live rebuild of alerts, Telegram and the pull server is deferred (roadmap P3). Env-only: `API_DOCS`, `API_ALLOW_NO_AUTH`, `RECONCILER_ENABLED`, `AUTO_MIGRATE`, `API_HOST`, `API_PORT`, which are never read from the database.
   - The remaining direct `os.getenv("WGOCTOPUS_...")` readers are class A or the route-time flags above (`DATABASE_URL`, `DATA_DIR`, `MASTER_KEY*`, `API_TOKEN*`, `SCHEMA_PATH`, `AUTO_MIGRATE`, `API_HOST`, `API_PORT`). `Settings.from_env()` remains as the fallback for components constructed without settings (tests).
5. **API and UI.** `GET/PUT /api/v1/settings` (writes to locked keys return 409 with the source). A settings page grouped as above, with source badges, lock icons, restart markers and secret placeholders. Admin role only. Not done.
6. **Docs and tests.** Per-key tests for precedence; update `deploy/README.md` so it states that ENV is optional apart from class A.

Implementation decisions (8a.2 steps 1-3):

- `failover_settings` is dropped in `0023` itself. Its single row is copied into the `settings` rows `failover_mode`, `failover_down_seconds`, `failover_proposal_ttl_seconds`, `failover_cooldown_seconds`, `failover_eval_interval` (source `db`); the downgrade recreates the table and copies the keys back. The failover API and UI read and write these rows through the store (same locked semantics, validation and audit names; the range checks that were table constraints now live in the registry).
- `*_FILE` secrets are re-read on every rebuild of the settings; a non-empty `*_FILE` wins over the plain variable, exactly as before. A present-but-empty variable counts as set.
- History keeps old and new values (non-secret) for the last 500 changes per key. Events carry no values (decision 3 below); secrets never record values anywhere.
- The bootstrap `prune` option does not touch settings (it only removes bootstrap-managed entities); seeded settings are never deleted.

## Decisions

1. API token: configurable in the UI (named, hashed tokens). The app must start with no ENV and be fully configured in the UI, and also support a maximally complete bootstrap (bootstrap file plus ENV produce a ready instance).
2. SSH keys: stored in the database, encrypted with the master key.
3. Settings change history: **option B** (dedicated `settings_history` table) plus a `settings.changed` event with the key and actor but no values. See the options below.
4. First-run takeover: **accepted** mitigation (one-time setup token in the log and in a `0600` file; setup mode ends once an admin exists).

### Status of the other pitfalls

| Pitfall | Status |
| --- | --- |
| Master key next to the database | **Decided and implemented (8a.1): envelope encryption** (see "Master key: accepted decisions" at the end). Original note: needed a separate analysis (threat model, alternatives such as ENV-only, OS keyring, external KMS, passphrase-derived key). Until decided, the canary check and the "never auto-generate over existing encrypted data" rule stay as design constraints. |
| First-run takeover | **Implemented (8a.3 stage 3).** Setup mode (see "Zero-env start: setup mode" below) with a one-time token. |
| Self-lockout through the UI | **Open.** CLI recovery (`reset-admin`, `reset-token`) is implemented (8a.3 stage 4); To be examined separately (which keys are lockout-prone, confirmation or auto-revert, CLI recovery). |
| Backups hold everything (DB plus key) | **Addressed.** The database snapshot and the master-key export are separate artefacts and must be stored separately; see [backup-restore.md](backup-restore.md). |
| Removed ENV reveals an old DB value | **Open.** Needs more thought: the shadowed-value display is a proposal, not a decision. |

## Zero-env start: setup mode and recovery (8a.3 stages 3-4)

Setup mode starts at boot (after migrations, key and settings are loaded) when all of these hold: the web UI is enabled, no enabled local admin with a password exists, no admin password is configured (`WEB_ADMIN_PASSWORD(_FILE)` or the stored setting) and OIDC is not configured. Otherwise setup is off and nothing changes for existing deployments: they never see `/setup` (404), there is no token file and no log line. The OIDC condition is an addition to the three above so a deployment that only uses SSO is not diverted.

- **Token.** A fresh `secrets.token_urlsafe(32)` at every start while setup is needed. It is written to `<data_dir>/setup.token` (mode 0600, replaced atomically) and printed in full in exactly one WARNING line at start: `Setup required: open /setup and enter the token from <path> (also printed here once: <token>)`. It is never logged elsewhere and never appears in a response, redirect, cookie or error. Without a usable data directory (for example an in-memory database) only the log line exists. The file is deleted when setup completes and whenever a start finds an admin.
- **Exposure while active.** Allowed: `GET/POST /setup`, `/healthz`, `/readyz`, `/static/*`. `/`, `/login` and `/ui/*` answer 303 to `/setup`; `/auth/*` and everything else needing the API answer 503 `{"error":"setup_required"}`. If an API token is already configured (env or stored) or `API_ALLOW_NO_AUTH` is set, the non-UI paths (`/v1`, `/metrics`, ...) keep their normal behaviour, so an existing integration is not interrupted. When setup is not active `/setup` is 404.
- **Submit.** Fields: token, username (default `admin`), password, confirm (same rules as every web account: at least 12 characters). The form is protected by a double-submit CSRF cookie (`SameSite=Strict`). A wrong token or CSRF value gives a generic 403 page; 5 failures per client address within 5 minutes (and 20 globally; behind a proxy the address is the proxy's) lock the form for 5 minutes, also for the right token. Validation errors re-render the form without echoing the token or passwords.
- **Race safety.** The decisive check is the database: every request re-checks for an admin (a positive result is cached), so setup closes for good as soon as one exists. Creation runs in one transaction under an in-process lock and, on SQLite, `BEGIN IMMEDIATE`, re-checking for an admin under the write lock; of two concurrent submits exactly one creates the account and the other gets 404 and writes nothing. On success the token file is removed, a web session cookie is set like a normal login and the browser is redirected (303) to `/ui/`. An audit event `web_account.created` with actor `setup` is recorded. The admin has no env password, so the UI owns it (no env lock).
- **Limitations.** With `WEB_ENABLED=false` and no admin there is no setup mode: use the CLI. An ephemeral database or data directory, or several replicas, are unsupported for setup (the token is per process; the file lives on one volume).

### Recovery commands

Both run offline against the database (`--db`, default the configured `DATABASE_URL`) and the key store; no running app is needed.

- `wgoctopus-orch reset-admin [--username admin] [--password-file PATH]` creates the local admin or resets the existing one: new password (read from the file, from stdin when piped, otherwise prompted twice), enabled, role admin, source local, that account's sessions revoked, a stale `setup.token` removed. Weak passwords are refused and nothing is echoed. If an env/DB admin password is configured for that user the command warns that the app re-applies the configured value at the next start. After it, the next start does not enter setup; if every admin is deleted instead, the next start re-enters setup with a new token.
- `wgoctopus-orch reset-token [--revoke-others]` creates a new named API token `cli-<YYYYMMDDHHMMSS>` (created by `cli`) and prints the plaintext once on stdout. By default it only adds a token and revokes nothing; `--revoke-others` also revokes every other stored token (not the env token: `WGOCTOPUS_API_TOKEN(_FILE)` values stay valid, and the command says so on stderr).

## API token without env

`WGOCTOPUS_API_TOKEN(_FILE)` is no longer required to build the app. **Named API tokens (8a.4 part 1, implemented).** Tokens live in the `api_tokens` table (migration `0024`): `id`, `name` (unique, 1-64 chars), `token_hash` (SHA-256 hex, unique index), `prefix` (first 4 characters of the random part, display only), `scope` (reserved, always `full`, not enforced: every token has the same access as the env token), `created_at`, `created_by`, `last_used_at` (refreshed at most every 60 s, errors ignored), `expires_at`, `revoked_at`. A token is `wgo_<256-bit random>`; only its hash is stored and the plaintext is returned once at creation. Every `/v1` request goes through `api_tokens.authenticate`: the env token (locked, always valid, not stored, compared with `hmac.compare_digest`) or one indexed lookup of the hash, then a revoked/expired check. With no env token and no active stored token `/v1` answers 401; `API_ALLOW_NO_AUTH` keeps its explicit meaning. An unreadable `API_TOKEN_FILE` still fails at start. `/healthz` and `/readyz` stay open.

Management: admin UI page `/ui/api-tokens`, REST `GET/POST /v1/api-tokens` and `DELETE /v1/api-tokens/{id}` (any API token or an admin web session with CSRF, like `/v1/web-accounts`; the list shows the env token as a locked, non-revocable entry `source: env`), and `wgoctopus-orch reset-token`. At most 50 active tokens; names are unique (`env` is reserved). Revoking the last active token is refused (409 `last_token`) unless an env token is set or `API_ALLOW_NO_AUTH` is on, so the API cannot be locked out from the UI. Events `api_token.created` and `api_token.revoked` carry only `{id, name, by}`. **Existing hash:** a pre-0024 `api_token_hash` setting is an encrypted secret whose key is not available inside a migration, so at startup (key loaded, before the first request; also by `reset-token`) it is moved into a token named `migrated` and the setting row is deleted (history rows stay). Downgrading drops the table. The bot needs no change: it sends a token as bearer like before. The zero-env gap (no way to obtain a token without env) is closed: create one in the UI after setup or with `reset-token`.

## Settings API and UI (8a.5, implemented)

Admin only (any API token, or an admin web session with CSRF). `GET /v1/settings` lists every registry key: `key`, `group`, `type`, `value`, `source` (`env` | `file-env` | `db` | `bootstrap` | `default`), `locked`, `editable`, `restart_required`, `secret`, `description`, `db_value_shadowed`. Secret keys (and `database_url`, which may embed a password) never return a value, only `set: true|false`. `GET /v1/settings/{key}` returns one item (404 for an unknown key). `PUT /v1/settings/{key}` `{value}` validates like the registry parser, stores the value (history and a value-free `settings.changed` event) and applies it live through `LiveSettings`; keys marked `restart_required` apply after a restart. `DELETE /v1/settings/{key}` removes the stored value (back to the default). Errors: 409 `locked_by_env` (set by env or a `*_FILE` variable), 409 `would_lock_out`, 422 `invalid` (with `message`), 422 `unknown_key`, 422 `not_editable` (class A, env-only keys are listed read-only). `db_value_shadowed: true` marks an env-locked key that still has a database row (the value is not shown for secrets); it becomes effective again when the environment variable is removed.

Self-lockout protection: `web_enabled=false` is refused (409 `would_lock_out`) when no API token (env or database) and no `API_ALLOW_NO_AUTH` exists, because nothing would be left to sign in with. Re-enabling and reverting to the default are always allowed. Other keys cannot remove all access: the web login stays on while `web_enabled` is true (cookie, session and OIDC settings do not affect the API or the recovery CLI), and `wgoctopus-orch reset-admin`/`reset-token` work regardless. UI: [web-ui.md](web-ui.md#settings). Bootstrap `settings.values` seed-once (above) is the file counterpart; its example is in [web-ui.md](web-ui.md#bootstrap-yaml).

## Event retention (implemented)

`events_retention_days` (class B, live, group `retention`, default `7`, env
`WGOCTOPUS_EVENTS_RETENTION_DAYS`) is a positive integer capped at 36500 days.
The settings API, UI, and environment parser reject values outside that
range. The pruner also caps stale stored values before building a `timedelta`.
Admins change it under **Settings → retention**; it is read at
the start of every cleanup run, so no restart is needed.

A background task starts with the application and runs independently of the
reconciler. It prunes immediately at startup and then hourly. Each run deletes
expired events in bounded batches (500 rows) with one transaction per batch,
so a large backlog does not hold a long write lock. The task uses
`asyncio.to_thread`, wakes on the shutdown event, and is awaited in the
lifespan teardown.
Set the retention before starting an upgraded deployment if it needs to keep more than seven days of existing history.

Pruning never exposes event payloads. Per-kind pruned counts and the maximum
pruned timestamp are folded into `event_summary` in the same transaction as the
delete. `wgoctopus_events_total` is therefore the live count plus the folded
count (monotonic across pruning), and
`wgoctopus_failover_last_event_timestamp_seconds` retains the latest failover
outcome timestamp. Metrics read live rows and the summary in one `UNION ALL`
statement, so a concurrent batch cannot make a counter move backwards.

Migration `0030_events_retention` rebuilds the SQLite `events` table with
`AUTOINCREMENT` and an index on `(ts, id)`. Its sequence floor is the larger of
the largest old event id and `alert_state.last_event_id`, even when the table
is empty; the alert cursor therefore cannot skip a new event when SQLite would
otherwise reuse the maximum ROWID. The same migration adds
`node_observed.last_connectivity_event` and backfills it from the newest
`node.unreachable`/`node.recovered` event, so connectivity deduplication keeps
working after history is pruned; the value is keyed to the observed row and is
deleted with its node, which protects against node id reuse.

## SSH keys in the database (8a.4 part 2, implemented)

Table `ssh_keys` (migration `0025`): `id` (never reused), `name` (unique, 1-64 chars), `public_key`, `private_key` and `passphrase` (both encrypted with the data key and listed in `keystore.ENCRYPTED_COLUMNS`), `fingerprint` (`SHA256:...`), `source` (`generated` | `imported`), `created_at`, `created_by`. The migration also adds a nullable `nodes.ssh_key_id` (FK, `ON DELETE RESTRICT`): it selects the stored key a node logs in with (`POST /v1/nodes` and `PATCH /v1/nodes/{id}` accept it, 422 for an unknown id; the node create form has an "SSH key" select). Only the public key and fingerprint are ever returned, rendered, logged or written to an event; the private key and passphrase cannot be read back.

Key resolution for a node connection (one function, `ssh_keys.resolve_client_key`, used by the SSH pool, the provisioning executor and the bootstrap-key removal step): 1. the node's own `ssh_private_key_enc`; 2. `nodes.ssh_key_id` (the stored database key, decrypted like any other; a dangling id raises an error instead of falling through); 3. env `WGOCTOPUS_SSH_KEY_FILE` (+ `SSH_KEY_PASSPHRASE_FILE`): when set it wins and **locks** the database default (UI/API cannot change it, 409 `locked`); 4. the database default key, setting `ssh_default_key_id` (class B, live, db source, integer or unset; env `WGOCTOPUS_SSH_DEFAULT_KEY_ID` overrides and locks it like any setting). The pool identity includes the node's `ssh_key_id` and the default key id (key rows are immutable), so changing either reconnects on next use. During provisioning the key used for the first login is the resolved one (`ssh_key_id` before the env/default key); once `mgmt_user` generates a per-node key, that key (step 1) takes over. Importing a passphrase-protected OpenSSH key needs `bcrypt` (the image installs `asyncssh[bcrypt]`).

Management (admin only: any API token or an admin web session with CSRF): UI `/ui/ssh-keys`; REST `GET /v1/ssh-keys` (public data plus `is_default`), `POST /v1/ssh-keys` with `{name, generate: true}` or `{name, private_key, passphrase?}` (the key is parsed before anything is stored; 422 `invalid_key` otherwise), `DELETE /v1/ssh-keys/{id}`, `GET`/`PUT /v1/ssh-keys/default` (`{id}` or `{id: null}`), and `POST /v1/ssh-keys/import-file` `{name?}` (copies the env key file into the database as an imported key; explicit only, never automatic; 409 `no_key_file` when the file is missing). At most 50 keys. A key cannot be deleted while it is the default or referenced by a node (409 `is_default` / `in_use`). Events `ssh_key.created`, `ssh_key.deleted` and `ssh_key.default_changed` carry only ids, names, source and actor; `settings.changed` for `ssh_default_key_id` records the integer id like any non-secret setting.

## Zero-env start: pitfalls

| Risk | Why it matters | Mitigation |
| --- | --- | --- |
| **First-run takeover** | An unconfigured app has no admin. Whoever reaches the port first creates the admin. | Setup mode prints a one-time setup token to the log and to a `0600` file in the data directory; the setup form requires it. Setup mode ends as soon as an admin exists. `API_ALLOW_NO_AUTH` is never implied by an empty config. |
| **Master key next to the database** | A generated key file beside the SQLite file protects only against a leak of the database file alone (for example a DB-only backup). It is not a defence against host compromise. | Say so in the docs. Back up the key separately from the DB. Allow `MASTER_KEY(_FILE)` from ENV for operators who want it elsewhere. |
| **Lost or regenerated key** | If the data volume is ephemeral but the DB persists (or the reverse), a freshly generated key cannot decrypt stored secrets, and silently generating a new one destroys them. | Store a key canary (a known value encrypted with the key) in the DB. On start: key present and canary decrypts, continue; DB has secrets but no usable key, **refuse to start** with a clear message; never auto-generate when the DB already holds encrypted values. |
| **Key rotation** | One master key for everything, no way to change it. | Provide a `rotate-master-key` command that re-encrypts all secrets in one transaction, with the old key supplied explicitly. |
| **Self-lockout through the UI** | Wrong `cookie_secure` over plain HTTP, a bad bind address or port, disabling local login before OIDC works, or a revoked last API token can make the UI unreachable. | Validators with ranges; a confirmation step for lockout-prone keys; a CLI recovery command (`reset-admin`, `reset-token`); and ENV overrides always win, so the operator can pin a safe value from outside. |
| **Bind address and port in the DB** | The server must read them before it starts listening, and the database is only opened in the lifespan after the socket is bound. | Decided: keep `API_HOST` and `API_PORT` env-only (class A). The image sets `0.0.0.0:8080` through the Dockerfile environment. |
| **API token rotation breaks clients** | The bot and scripts use one token. | Several named tokens at once with an overlap window; hashed storage; show the value once at creation. |
| **Removed ENV reveals an old value** | A DB value may have been stale for months behind a locked ENV value. Removing the variable silently changes behaviour. | The UI shows the shadowed DB value next to the locked ENV value ("becomes X when the variable is removed"). Do not copy ENV values into the DB. |
| **Backups now hold everything** | The database holds all secrets, so the DB backup and the key become one critical unit. | The backup and restore task (P0) must handle the key and the canary together, and the restore drill must start the app with the restored pair. |
| **Secret leakage** | Secrets in API responses, logs, error pages, settings history or bootstrap files. | Write-only secret fields; log redaction; history records "changed" markers, never values; bootstrap secrets only through `{env:}` / `{file:}` references. |

## Zero-env vs pre-configured: pros and cons

| | Zero-env (configure in the UI) | Pre-configured (ENV and bootstrap) |
| --- | --- | --- |
| Pros | Nothing to prepare; a single image and a volume are enough; secrets never appear in manifests; easy to try out. | Reproducible and automatable; no first-run exposure window; works with GitOps and secret managers; disposable instances. |
| Cons | First-run takeover window; key file lives on the same volume; configuration is not captured in version control. | Secrets in the environment can leak through process listings and orchestrator manifests; locked values need an ENV edit and restart to change. |

Both modes are supported. A pre-configured instance can also start with the setup step already satisfied (admin password and tokens from ENV or bootstrap), so no setup mode is exposed.

## Settings change history: options

| Option | Pros | Cons |
| --- | --- | --- |
| **A. Reuse the `events` table** | No migration; existing UI and alert plumbing. | `events` describes runtime state transitions, is pruned, and feeds the alert engine (risk of noise and of values leaking into notifications); awkward to diff or restore from. |
| **B. Dedicated `settings_history` table** (key, old, new, source, actor, time) | Queryable per key; clear retention; supports "restore previous value"; secrets stored as a "changed" marker only. | New table, migration and code. |
| **C. Whole-document snapshots** (like node revision history, Stage E) | Reuses the diff, restore and pin pattern; one-click rollback of a bad batch. | Coarse; ordering and concurrency between editors; snapshots must scrub secrets; larger storage. |

Recommendation: **B**, plus one lightweight `settings.changed` event carrying the key and actor but no values, so operators can be notified without leaking anything. Revisit C only if bulk rollback is needed.

## Master key storage: analysis

Status: **analysis for decision**, not decided. Not verified against `crypto.py` (assumed: one Fernet key encrypts secrets directly).

### What the key protects

SSH private keys (root on every node), Telegram and OIDC secrets, and per-node secrets. The orchestrator must use them **unattended** (restarts, failover at night). Therefore any key the process can read without a human is also readable by whoever compromises the running process or the host. No storage option fixes that; the choice only decides which *other* leaks are covered.

### Threat model

| Threat | Covered by separating key from DB? |
| --- | --- |
| T1. DB file leaks alone (DB-only backup, SQL read bug, copied dump) | Yes. This is the main win. |
| T2. Whole data volume leaks (snapshot, disk image, volume backup) | Only if the key is on a different volume. |
| T3. Process or host (root) compromise | No, for any unattended option. |
| T4. Key leaks via environment (`/proc/<pid>/environ`, `docker inspect`, manifests, CI logs) | Only for non-ENV storage. |
| T5. Key lost while DB survives | Not a confidentiality issue, but data loss; needs backup of the key. |

### Options

| Option | Pros | Cons | Zero-env? |
| --- | --- | --- | --- |
| **A. Auto-generated file in the data dir** (0600) | Zero setup; unattended; no ENV exposure (T4). | Same volume as the DB, so T2 is not covered; T1 only if backups copy the DB alone. Easy to lose or to back up together with the DB. | Yes |
| **B. File from a separate mount** (`MASTER_KEY_FILE`, e.g. a Docker/K8s secret or another volume) | Covers T1 and T2; standard practice. | Operator must provision it. | No |
| **C. ENV value** | Simple. | Exposed via T4; shows up in manifests and CI. | No |
| **D. Passphrase-derived (KDF), entered at startup** | Key is never stored. | Needs a human after every restart. A sealed orchestrator cannot reconcile, probe or fail over. The data plane survives, but automatic failover does not. | Partly (unseal page) |
| **E. OS facility** (systemd-creds, TPM, keyring) | Hardware or OS binding. | Host-specific; unusable in plain containers. | No |
| **F. External KMS/Vault** (envelope encryption) | Strongest; central audit and rotation. | Heavy dependency; orchestrator now depends on its availability at start. | No |

### Design recommendation

1. **Envelope encryption regardless of where the key lives.** A random data key (DEK) encrypts all secrets; the DEK is stored in the DB wrapped by the master key (KEK). Rotating the KEK re-wraps one value instead of re-encrypting every secret, and the provider can change without touching data.
2. **Pluggable KEK provider, resolved in this order:** `MASTER_KEY` / `MASTER_KEY_FILE` (B or C) > existing key file in the data dir > generate file (A) only when the DB holds no encrypted data. F and D can be added later as providers.
3. **Zero-env default is A, with an honest warning.** While the key comes from the data-dir file, the UI shows a persistent banner: "master key is stored next to the database; for production supply it from a separate mount".
4. **Canary and refuse-to-start stay:** a missing or wrong key with existing encrypted data stops startup; it never generates a new key.
5. **Recovery tooling:** CLI `rotate-master-key`, and an export of the key for backup that is kept apart from DB backups (see [backup-restore.md](backup-restore.md)).
6. **Migration:** existing installs use the current key directly. First start after the change wraps a new DEK with it, or treats the old key as the DEK. Pick one and test it with real-data copies.

### Pitfalls

- A key in the image, in git, or in the bootstrap file defeats everything; bootstrap may only reference it through `{env:}` / `{file:}`.
- File mode and ownership: the container user must own it, mode 0600; refuse to start if it is world-readable.
- Backups: a DB-plus-key backup in one archive gives up T1 and T2. The procedure in [backup-restore.md](backup-restore.md) keeps them apart.
- Fernet keys carry no version; the wrapped-DEK format needs a version field to allow later algorithm changes.

### Decision needed

Accept: envelope encryption, provider order above, default A with banner? Then the backup task and the setup flow can proceed on top of it.

## Master key: accepted decisions (envelope encryption)

Status: **implemented** (roadmap 8a.1). Code: `orchestrator/src/wgoctopus_orch/keystore.py`, migration `0022_crypto_keys`.

1. **Scheme.** A random data key (DEK) encrypts all stored secrets. The master key is a key-encryption key (KEK) that only wraps the DEK. The wrapped DEK, a format `version` and a canary (a known value encrypted with the DEK) live in the database. A secret is never encrypted directly with the KEK.
2. **Algorithm.** Fernet for both the DEK and the wrapping, with a `version` field in the wrapped format so the algorithm can change later (for example to AES-256-GCM).
3. **Migration of existing installs.** The current master key becomes the DEK as is (no secret is re-encrypted). A new KEK is then created or supplied, and it wraps that DEK. Test on a copy of real data before release. Rotating the DEK itself is the manual, danger-zone `rotate-keys` command below.
4. **Storage.** A dedicated table `crypto_keys` (version, wrapped DEK, canary, created_at, KEK id/fingerprint). It does not depend on the generic `settings` table (task 8a).
5. **KEK providers, resolved in order:** `WGOCTOPUS_MASTER_KEY` / `WGOCTOPUS_MASTER_KEY_FILE` > existing key file in the data directory > generate a file (only when the database holds no encrypted data). KMS and passphrase providers can be added later.
6. **Zero-env default** uses the generated file and shows a persistent UI banner: the key is stored next to the database.
7. **Startup rules.** Canary mismatch or a missing KEK with existing encrypted data stops startup with a clear message; a new key is never generated over existing data. The DEK lives in process memory only and is never logged.
8. **Tooling.** CLI `rotate-master-key` (re-wraps the DEK in one transaction) and a key export for backup, kept apart from database backups.

Implementation notes:

- **Data directory.** `WGOCTOPUS_DATA_DIR`, else the directory of the SQLite file. Only SQLite URLs are supported. The generated key is `<data_dir>/master.key`: created exclusively with mode `0600` and fsync. A world-readable file is refused at start; a file readable by its group (`0440`/`0640`, typical for Kubernetes secret mounts with `fsGroup`) logs at INFO only; a group-writable one (`0020` bit) logs a warning.
- **Table.** `crypto_keys(id, version, wrapped_dek, canary, kek_fingerprint, is_active, created_at)`, one active row. `version` is the wrap-format version (1 = Fernet). `kek_fingerprint` is the first 16 hex characters of the SHA-256 of the KEK.
- **Startup.** Migrations run first, then the key is loaded; an injected `crypto=` (tests) skips both. Row present: the KEK comes from the providers (never generated) and the wrapped DEK and the canary must verify, otherwise the start is refused. No row and no encrypted data: the KEK comes from the providers or a new `master.key` is generated, a random DEK is created and wrapped. No row but encrypted data (existing install): the old key must be supplied in `WGOCTOPUS_MASTER_KEY(_FILE)`; it is verified against one stored secret and becomes the DEK as is.
- **Legacy installs: KEK equals DEK.** After the automatic migration the supplied key is both the DEK and the KEK, so nothing is re-encrypted and the env var keeps working unchanged. Run `rotate-master-key` to separate them; until then the wrapping adds no protection.
- **`wgoctopus-orch rotate-master-key [--db URL] (--new-key-file PATH | --generate)`.** Re-wraps the DEK in one transaction; the DEK and canary are untouched. With a file key the new key is written to `master.key.new` first, the database is committed, then `master.key.new` replaces `master.key`. If the process dies in between, the next start tries `master.key.new` when `master.key` fails and promotes it. Prints the new fingerprint, never the key. A KEK supplied through the environment must be updated by the operator (or the variable removed to use `master.key`).
- **`wgoctopus-orch export-key [--db URL] (--out FILE [--force] | --stdout)`.** Writes the effective KEK to a `0600` file (refuses to overwrite without `--force`) or to stdout. Keep the export apart from database backups.
- **`wgoctopus-orch backup [--db URL] --out FILE [--force]`.** Copies an existing SQLite database through the online backup API (committed WAL included, no migrations, source never created), verifies `PRAGMA integrity_check`, writes a single-file snapshot with mode `0600`, and refuses to overwrite without `--force`. It also refuses the live database and its `-wal`/`-shm`/`-journal` sidecars, a symlink destination, and any destination that already has SQLite sidecars (stale WAL pairing is never allowed, even with `--force`). It never reads or embeds the master key. See [backup-restore.md](backup-restore.md).
- **`wgoctopus-orch rotate-keys [--db URL] [--confirm]`.** Danger zone, manual only (nothing schedules it): stop the API, then rotate the master key and data key offline. Both dry run and confirmed rotation require exclusive database ownership and an existing SQLite database; dry run makes no database or key changes or migrations. It may create persistent cooperative lock files and SQLite sidecars, including transient WAL shared-memory (`-shm`) files; do not remove cooperative lock files. With `--confirm`, the command re-wraps the DEK and then re-encrypts the database with a fresh DEK. Keep a tested backup. Restart the API to load the new DEK, then run `wgoctopus-orch rotate-ssh-key --all` through the API to rotate per-node management keys; check its results for failures. The CLI never falls back to direct SSH. The summary flags secrets the command does not rotate: database secrets re-encrypted under the new DEK but still valid at their source (`instances.private_key_enc`, agent tokens, SSH passwords, stored `ssh_keys`/`peers` key material) must be rotated there, historical `node_revision_history` states are advisory (truncate after a real compromise), and external secrets (`telegram_token`, `web_admin_password`, `oidc_client_secret`, `ssh_key_file`, `ssh_key_passphrase_file`) must be changed in the environment. An env-sourced KEK still wins over the newly written `master.key`: update `WGOCTOPUS_MASTER_KEY(_FILE)` (or unset it) before the next start.
- **Warning.** While the key comes from `master.key` the start logs: "master key is stored next to the database; supply it from a separate mount for production". The UI banner is a later stage.

Still open: the restore drill (the documented procedure and tooling are in [backup-restore.md](backup-restore.md)) and the hardening of SSH access. The restricted `authorized_keys` (`restrict,port-forwarding,permitopen="127.0.0.1:<agent_port>"`) and per-node keys are done (roadmap 6a); short-lived SSH certificates remain (optional, later), which reduces the damage of a leak more than any key storage.

## Removed settings

- `telegram_allowed_user_ids`: Telegram button access now comes from users with a linked Telegram id and the admin/operator role (enabled users only). Migration 0026 deletes a stored row.
- `client_endpoint_host`: the endpoint host is per instance (`endpoint_host` on the instance). Migration 0026 copies a stored global value to instances without their own endpoint host. `WGOCTOPUS_CLIENT_ENDPOINT_HOST` is no longer read; `/v1/peers/{id}/config` still accepts an `endpoint_host` query parameter.
