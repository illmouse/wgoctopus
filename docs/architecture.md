# Architecture

When a pull tunnel connects, the orchestrator records the connection event and force-kicks reconciliation for that node so convergence starts immediately rather than waiting for its retry backoff.

## Client (probe) mode

Client mode configures a synthetic probe interface and installs no firewall
rules. `listen_port: 0` lets the daemon choose a random port, and peer endpoints
must be IP literals rather than hostnames. It is intended for synthetic probes
orchestrated from the orchestrator.

The client keeper periodically re-arms configured peers with persistent keepalive
after 20 seconds without a first handshake or 150 seconds since the last one.
It rate-limits re-arms to once per peer per 30 seconds. The default interval is
10 seconds; `--keeper-interval` changes it and `--keeper-disable` turns it off.

## Components

The agent accepts `--apply-timeout` (default `60s`) to bound how long its management API waits for a state apply; expired requests receive HTTP 504.

- **Orchestrator:** central source of truth for servers, interfaces, peers, and obfuscation parameters. It uses FastAPI and SQLite. It renders desired state, reconciles it to agents, exposes a REST API for bot/UI clients, and monitors liveness. The initial Telegram bot is a module in this service.
- **Agent:** one per node, managing N AWG interfaces alongside `amneziawg-go`. It accepts declarative state over an authenticated management API, applies incremental UAPI changes, sets up tunnel addresses and forwarding/NAT rules, persists last applied state, and restarts a failed daemon.

On shutdown, the agent stops managed daemons but leaves its owned iptables rules in place. This avoids unnecessary firewall changes during process shutdown; the next boot idempotently reconciles rules to the persisted desired state.
- **Management:** over SSH, not a management WireGuard. The orchestrator pushes to agents through an SSH tunnel (`push`), or agents dial in and reverse-forward their API (`pull`). Management connectivity establishes node liveness only, not client-path health.
- **Hop:** UDP DNAT forwarder implemented in the agent (`internal/hop`, `--hop-enabled`). The orchestrator selects a backend; genuinely new UDP flows use the applied DNAT rule.

### Hop mode

**Implemented.** The agent-owned nat chains are `WGOCT_HOP_DNAT` and `WGOCT_HOP_SNAT`; the filter chain is `WGOCT_HOP_FWD`. Rules are tagged `wgoct:hop:<listen_port>`. A backend switch rewrites DNAT and forwarding rules but does not flush conntrack: matching a tuple cannot prove flow ownership. After applying the rules, genuinely new UDP flows can use the new backend. Existing flows, including flows created while the route was absent, may retain old NAT mappings until conntrack expires; an existing stream may be interrupted, and fast migration of old flows is not guaranteed. Other firewall rules, routing and backend availability also affect delivery. Hop support is opt-in with `--hop-enabled`. IPv4 forwarding must already be enabled and the hop IP assigned to its WAN interface; the agent does not modify either. Changing `backend_ip` is normal failover, but may interrupt existing streams.

Hop nodes use the same orchestrator push/reconcile path and `/v1/state` agent contract as AWG nodes, with empty `interfaces` and a `hop` section. Start their agent with `--hop-enabled`.

### Failover

The failover engine evaluates each linked instance with a synthetic probe. A probe must remain `DOWN` for `WGOCTOPUS_FAILOVER_DOWN_SECONDS`; `UNKNOWN` neither triggers nor resets the timer, while `UP` resets it. The probe runner may be the active node (it is not an independent vantage point, but is permitted). The hop must be `IN_SYNC`, and when multiple probes exist, failover is suppressed if all are down. A runner that is not `IN_SYNC` has an `UNKNOWN` probe status and does not trigger failover.

Candidates are enabled AWG standby placements with `IN_SYNC` node status and a successful latest scrape showing the instance interface up. Highest placement weight wins, then lowest node ID. No candidate emits one `failover.no_candidate` event per down episode. One pending proposal per instance and the post-execution cooldown prevent repeated switching. Proposals expire, cancel if the signal/active placement/candidate becomes invalid, and can be confirmed or rejected; `auto` executes immediately and `off` disables evaluation. Switching updates placement and hop revisions through the normal service path. Signal timers reset on restart.

## Storage and recovery

The application database contract permits only file-backed `sqlite:///...` and
`sqlite+pysqlite:///...` URLs, with relative or absolute paths. The default is
`sqlite:///./wgoctopus.db` when `WGOCTOPUS_DATABASE_URL` is absent. Empty URLs,
in-memory and SQLite URI databases, query parameters, other drivers and other
backends are rejected before engine creation or migration. Import commands also
accept an ordinary filesystem path. Direct Alembic uses the environment URL when
set and otherwise its configured URL; the application migration helper uses its
explicit target or the application default. Other programmatic Alembic callers
use their configured URL. Filesystem ownership checks are separate.

Deployment must run only one orchestrator instance and one worker at a time,
including during upgrades. Stop the old instance before
starting its replacement. This is a deployment precondition, not an application
invariant. Do not design detection, exclusion or other safeguards against a
second instance. Existing cooperative local ownership protects its participating
operations only; it is not a general instance-exclusion guarantee. Remote flock
is separate. SQLite WAL relies on host-local shared memory: different hosts
cannot concurrently access the same live WAL database via shared storage.

Regular, consistent SQLite backups and a way to restore them are required.
Snapshots must include committed WAL changes; copying just the live database
file is insufficient. Keep the matching master key separately. If the database
prevents startup, the orchestrator must log the cause clearly without secrets
and explain how to recover from the default backup location even when the
service cannot start. The backup interval, default location and choice of
manual or automatic restore are open. These are requirements, not claims about
[current tooling](backup-restore.md).

After a restart, remote work may still be running or may have completed even
if the local operation was interrupted. An unknown outcome is not evidence of
database corruption. Restoring a snapshot cannot undo remote effects or prove
completion. Check the target before retrying; do not replay work blindly.

## Configuration principle

This is a design invariant. New settings must follow it.

1. **Everything is configurable in the UI.** Every orchestrator setting has a representation in the web UI (and API), stored in the database.
2. **Some settings may also come from ENV or BOOTSTRAP.** Neither is required for any setting. Two supported ways to run: (a) **zero-env**: the application starts with no environment variables at all and is fully configured in the UI (first run goes through a protected setup step, see configuration.md); (b) **fully pre-configured**: ENV plus a bootstrap file produce a ready instance with no manual steps. Both must keep working.
3. **ENV values are locked.** A setting supplied through an environment variable is shown in the UI with its effective value and a source badge (`env`), read-only. The API rejects writes to it. To change it, remove the variable from the environment (and restart); the UI value then becomes editable.
4. **BOOTSTRAP is a seed.** A value from the bootstrap YAML is written to the database only if no value exists there yet. After that it is an ordinary UI-editable setting; a restart does not overwrite it. (Bootstrap-managed entities such as instances, nodes and placements follow their own apply rules in [web-ui.md](web-ui.md).)
5. **Precedence:** `env` (locked) > database (UI, or seeded from bootstrap) > built-in default. The UI shows the source of each effective value: `env`, `ui`, `bootstrap` (seeded and not changed since) or `default`.
6. **Minimal bootstrap values.** Only what is needed to open the database and decrypt secrets lives outside it: the database location (default: a SQLite file in the data directory), the master key, and the settings needed before the database can be read: the listen address and port (`API_HOST`, `API_PORT`; the image default is `0.0.0.0:8080` from the Dockerfile environment) and the app-construction flags `API_DOCS`, `API_ALLOW_NO_AUTH` and `RECONCILER_ENABLED`, all env-only. Both have safe defaults: if no master key is supplied, one is generated on first run and stored in a `0600` file in the data directory. Everything else, including the API token, SSH keys and Telegram/OIDC settings, lives in the database. A value supplied through ENV always overrides the database (principle 3).
7. **Secrets.** Secret values (tokens, passwords, keys) are never displayed or returned by the API. The UI shows only whether a value is set and its source. Secrets stored in the database are encrypted with the master key. API tokens are stored as hashes, not encrypted (they are only ever compared).
8. **Changes apply live where possible.** A setting that needs a restart is marked as such in the UI. Prefer reading settings through an accessor at use time over capturing them in constructors.

Implementation status: not implemented; see the roadmap (Configuration in the UI).

Stored secrets use envelope encryption: a random data key (DEK) encrypts them and the master key is only a key-encryption key (KEK) that wraps the DEK in the `crypto_keys` table. The KEK comes from `WGOCTOPUS_MASTER_KEY(_FILE)`, else `<data_dir>/master.key` (generated on first start of an empty database). A missing or wrong KEK with an existing database stops the start; a new key is never generated over existing data. See [configuration.md](configuration.md#master-key-accepted-decisions-envelope-encryption).

## Data flows

1. An operator or bot/UI updates desired configuration through the orchestrator API.
2. The orchestrator validates and stores it, renders a complete per-node state with a monotonic revision, and pushes it to the node agent.
3. The agent compares desired state with live device state, applies changes through AWG UAPI without replacing all peers, and reports applied revision/checksum.
4. Agents expose health and Prometheus metrics. `HealthChecker` polls each enabled node's agent `GET /healthz` every `WGOCTOPUS_HEALTH_INTERVAL` (default 15 s). A node is marked unhealthy after `WGOCTOPUS_HEALTH_FAIL_THRESHOLD` (default 3) consecutive failures and recovers on the next success; the result is stored in `node_observed` (`healthy`, `last_error`, `last_seen_at`). A synthetic probe peer, probed through the hop endpoint, verifies the client path.

All nodes of one logical server share the same server keys, peers, and obfuscation settings. Failover therefore requires clients to re-handshake; sessions are not replicated. Active/standby comes first. Active-active with hop selection by client source IP using nftables `jhash` is a later option.

## Reconciliation

The orchestrator periodically compares rendered desired state with each enabled agent and pushes revisions that are not applied. Unreachable nodes use exponential backoff starting at 5 seconds and capped at 300 seconds, with ±20% jitter. Dangerous changes require an explicit `apply_dangerous` action; revision-ahead, invalid, unauthorized, and dangerous responses are blocked and rechecked after 300 seconds. Events such as unreachable, recovered, and blocked are emitted only on state transitions. If the agent's checksum changes without a revision change, the orchestrator reports `node.drift` and does not auto-fix it. Reconciliation status and retry deadlines are memory-only and are lost on restart.

If an agent already holds the desired revision but the orchestrator has no matching observation, reconciliation adopts that applied revision without sending another PUT.

## Failure modes

| Failure | Effect | Recovery / limitation |
| --- | --- | --- |
| Orchestrator unavailable | Existing data plane continues on last applied state; peer edits and automatic failover stop. | Agent retains persisted state; reconcile when control plane returns. |
| Agent or AWG daemon exits | That node's interfaces become unavailable. | Agent restarts the daemon; orchestrator detects loss through health checks and failover may switch instances. |
| Management tunnel unavailable | Node cannot be managed or confirmed live over the management path. | Does not itself prove client traffic is broken; investigate separately. |
| Hop backend failure | Client traffic through that hop fails. | The probe detects the failure; failover may switch the backend. Existing flows may remain mapped to the failed backend and be interrupted. |
| Orchestrator store lost | Central desired state is lost. | Back up the orchestrator store and its master key separately; see [backup-restore.md](backup-restore.md). |
| Obfuscation S/H parameters changed | Existing client compatibility is broken. | Treat as a dangerous change and require explicit acknowledgement. |

## Trust and security

Diagnostic text must pass through a shared module that masks exact matches of
available current secrets before database writes, without changing functional
data or credentials. Unknown secrets and partial secret values are not guaranteed
to be masked. Currently only provisioning diagnostics are connected; other
diagnostic write paths still need integration, so this is not global protection.

The push control plane uses an outbound SSH connection from the orchestrator to each node. SSH forwards an ephemeral orchestrator loopback port to `127.0.0.1:<agent_port>` on the node; HTTP requests then use bearer authentication. The agent remains loopback-bound and is not exposed publicly. SSH host keys are strictly checked against `WGOCTOPUS_SSH_KNOWN_HOSTS` by default; an unknown key is rejected. With `WGOCTOPUS_SSH_TOFU=true`, the first presented key is recorded atomically in the known-hosts file (created mode 0600), and subsequent connections verify it strictly; a changed key is rejected even when TOFU remains enabled. TOFU is vulnerable to interception during first enrollment, so verify host keys out of band whenever possible. The agent token is decrypted only when opening a session.

Push-mode SSH connections are persistent (`ssh_pool.py`): the orchestrator keeps one long-lived SSH connection per node, together with one cached loopback forward listener, and every operation (health check, reconcile push, metrics scrape, stats refresh) only opens a short-lived HTTP client against that listener, which costs one forwarded channel instead of a new SSH login. Host key verification and authentication therefore happen once per connect. The connection is keyed by node id plus its connection parameters (host, port, user, agent port, node key/password, global key file, known-hosts, TOFU); any change drops it and reconnects. Provisioning keeps its own one-off connections and pull mode is unchanged.

- **Single connect, shared backoff.** A per-node lock lets only one connect run; concurrent operations wait for it. After a failed connect every operation fails fast with `SshBackoffError` (an `OSError`, so `auto` mode still falls back to the pull tunnel) until `min(5*2^(n-1), 300)` seconds (+-20% jitter) pass; success resets it. The health checker, reconciler and scrape treat it as "agent unreachable" and never dial during the backoff; it still counts towards `WGOCTOPUS_HEALTH_FAIL_THRESHOLD`, and `node.unreachable`/`node.recovered` semantics are unchanged.
- **Hung-connection detection.** SSH keepalives default to every 15 s with 2 misses (`WGOCTOPUS_SSH_KEEPALIVE_INTERVAL`, `WGOCTOPUS_SSH_KEEPALIVE_COUNT`). Any transport-level failure or cancellation of an operation triggers a liveness check, and a dead connection is aborted so the next operation reconnects (subject to backoff). A watchdog (`WGOCTOPUS_SSH_WATCHDOG_INTERVAL`, default 30 s, 0 disables) opens a forwarded channel to the agent port over each established connection and closes it again; this needs no exec permission, only the forwarding the tunnel already uses, and covers TCP, SSH transport and channel multiplexing. A refused agent port counts as alive; a timeout, lost connection or OS error aborts the connection. The watchdog also closes connections of disabled, deleted or pull-mode nodes; connections are closed on node deletion, disable and shutdown.
- **Observability.** `/metrics` exposes `wgoctopus_ssh_connection_up`, `wgoctopus_ssh_connection_age_seconds`, `wgoctopus_ssh_reconnects_total`, `wgoctopus_ssh_connect_failures_total` and `wgoctopus_ssh_last_ok_timestamp_seconds` per node, and the node API returns the in-memory `ssh_connection` object (state `connected|connecting|backoff|down`, `connected_since`, `last_ok_at`, `last_error`, `reconnect_count`, `consecutive_failures`). State is memory-only and resets on restart. Logs and event data must not contain tokens, request bodies, private keys, or PSKs. Protect and back up the orchestrator store, which contains sensitive desired state.
## API and lifecycle

The HTTP API exposes the synchronous service layer at `/v1`. FastAPI owns a SQLAlchemy session per request and commits only after successful completion. Startup optionally migrates the database, then starts the in-process reconciler and (unless failover mode is `off`) a periodic failover evaluator; shutdown signals and awaits these tasks. Proposal listing/decision endpoints expose the failover engine through bearer-authenticated API routes. Run one Uvicorn worker only. Mutations kick affected nodes. A bearer token is required unless development-only no-auth mode is explicitly enabled; `/healthz` and `/readyz` are public. Readiness checks database access and encryption. The peer-config endpoint is the sole API response containing client secrets; OpenAPI is disabled by default.
# Monitoring environment

`WGOCTOPUS_METRICS_PUBLIC` defaults to `false`; set it to `true` to disable bearer authentication on `/metrics` only. Restrict public metrics at the network boundary.
# Alerts

The alert dispatcher reads persisted events and delivers plain-text Telegram notifications for node, probe, and switch events. Its `alert_state` cursor prevents historical replay; it supports flap suppression and a per-minute rate limit. Promotion confirmation buttons are part of the failover stage.

| Variable | Default | Purpose |
|---|---|---|
| `WGOCTOPUS_TELEGRAM_TOKEN` / `_FILE` | unset | Telegram bot token; file wins |
| `WGOCTOPUS_TELEGRAM_CHAT_ID` | unset | Destination chat(s), comma-separated |
| `WGOCTOPUS_TELEGRAM_API_BASE` | `https://api.telegram.org` | Telegram API base |
| `WGOCTOPUS_ALERTS_ENABLED` | `auto` | `auto`, `true`, or `false` |
| `WGOCTOPUS_ALERT_DELAY_SECONDS` | `60` | Flap suppression delay |
| `WGOCTOPUS_ALERT_MAX_PER_MINUTE` | `20` | Delivery limit |
| `WGOCTOPUS_ALERT_POLL_SECONDS` | `5` | Event polling interval |
| `WGOCTOPUS_ALERT_KINDS` | empty | Optional comma-separated event kinds |
| `WGOCTOPUS_TELEGRAM_BUTTONS` | `auto` | Enables orchestrator callback polling; keep `false` when deploying the separate `bot/` module. |
| `WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS` | `auto` | Attach Confirm/Reject buttons to proposed failover alerts; auto follows alert enablement. |

With the separate `bot/` module deployed, use one bot token and set `WGOCTOPUS_TELEGRAM_BUTTONS=false` so only that module runs `getUpdates`; set `WGOCTOPUS_TELEGRAM_FAILOVER_BUTTONS=true` to include decision buttons in orchestrator alerts.
# Telegram failover confirmation

The orchestrator can attach Confirm/Reject inline buttons to failover proposals. A long-polling `getUpdates` client accepts callbacks only from configured Telegram user IDs and only in the configured chat. Updates are persisted in `alert_state` to avoid replay after restart. This is outbound-only; configure no Telegram webhook, and run only one orchestrator instance per bot token because Telegram does not support concurrent pollers reliably. Callback decisions use the same failover engine as the API.
# AWG 3.x adds optional header protection, content padding, rekey/reject/keepalive timing, handshake attempts, random trailers, and cookie disabling. Header protection, random trailers, cookie disabling, and content padding changes require `allow_dangerous`; timing changes do not.
# Pull connectivity

Agents may optionally establish an outbound, host-key-pinned SSH connection
and reverse-forward their API to the orchestrator. This is a fallback to the
usual orchestrator-initiated tunnel; API authentication and bearer-token
requirements remain unchanged.
# Pull mode (orchestrator side)

In pull mode the orchestrator accepts agent-initiated SSH connections and exposes only an SSH reverse TCP forward bound to loopback. The node's configured OpenSSH public key authenticates the connection; HTTP requests to the forwarded agent API retain the existing bearer-token contract. Configure the listener and pinned host key fingerprint out of band.
