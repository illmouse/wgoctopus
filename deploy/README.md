# Deployment notes

This project ships no deployment manifests (Kubernetes, Compose, systemd, ...).
Deploy the way that suits your environment. A starting point for unattended
setup is [`bootstrap.example.yaml`](bootstrap.example.yaml); local setup is in
[`docs/dev.md`](../docs/dev.md).

## Images

`ghcr.io/illmouse/wgoctopus-orchestrator`, `-bot` and `-agent`. Tags:
`main-latest` (tip of main) and `v*` (releases).

When building the orchestrator with Podman, use Docker image format to retain
the Dockerfile healthcheck, for example from the repository root:
`podman build --format docker -f orchestrator/Dockerfile .`. The default Podman
OCI format does not preserve Dockerfile `HEALTHCHECK` metadata.

## Orchestrator requirements

- Run a **single replica**: state is SQLite and must not be shared.
- Persistent data dir `/var/lib/wgoctopus` (SQLite DB).
- Listens on port 8080; `/livez` checks liveness and `/readyz` checks normal-service readiness. The image healthcheck uses `/livez`; recovery stays live but is not ready. `/healthz` remains a normal-service-only compatibility endpoint.
- Runs as non-root uid 10001; make the data dir writable by it.
- For a new empty installation, first initialize the database using the explicit recovery procedure (or temporarily set `WGOCTOPUS_AUTO_INIT=true` with automatic migration enabled). Check mounts and backups first; see [initialization and recovery](../docs/backup-restore.md). Disable auto-init after installation. Once initialized, open the UI: the log shows one WARNING line `Setup required: open /setup and enter the token from <path> (also printed here once: <token>)`; enter that token (also in `/var/lib/wgoctopus/setup.token`) at `/setup` to create the first admin. Until then the UI redirects to `/setup` and the API answers 503 `setup_required` (unless an API token is already configured). A fresh token is generated at each start while setup is needed; treat the log as sensitive. Limits: needs `WEB_ENABLED` (default), a persistent data dir and a single replica.
- Recovery without the UI (run inside the container, same data dir): `wgoctopus-orch reset-admin [--username admin] [--password-file F]` and `wgoctopus-orch reset-token [--revoke-others]` (adds a new named API token and prints it once; other tokens stay valid unless `--revoke-others`). Named tokens are managed in the UI at `/ui/api-tokens`. Management SSH keys can be generated or imported (encrypted in the database) at `/ui/ssh-keys`; `WGOCTOPUS_SSH_KEY_FILE` still works and takes precedence over the database default.
- Optional env pre-configuration (each also accepts a `_FILE` variant for secrets mounted as files), which skips setup mode:
  - `WGOCTOPUS_API_TOKEN` (shared with the bot as `ORCH_TOKEN`)
  - `WGOCTOPUS_WEB_ADMIN_PASSWORD`
- Master key (optional): `WGOCTOPUS_MASTER_KEY` or `WGOCTOPUS_MASTER_KEY_FILE` (Fernet key). Without it, the first start of an empty database generates `master.key` (mode 0600) in the data directory (`WGOCTOPUS_DATA_DIR`, default: the directory of the SQLite file) and logs a warning that the key sits next to the database. For production supply the key from a separate mount. An existing install must keep supplying its current key once; it is adopted automatically. The orchestrator refuses to start when the database has a wrapped key but the master key is missing or does not match, and never generates a new one over existing data. Use `rotate-master-key` and `export-key` (see [configuration.md](../docs/configuration.md)).
- Provisioning (optional): `WGOCTOPUS_FAIL2BAN_IGNOREIP` (comma/space separated IPs or CIDRs) is added to the node fail2ban `sshd` jail `ignoreip` on each provisioning run. Set it to the orchestrator's egress address (in a cluster this is the egress/NAT address, which the app cannot discover). A master key file readable by its group (0440/0640, e.g. a Kubernetes secret mount) is accepted and logged at INFO.
- SSH private key and `known_hosts` for push mode (SSH provisioning).
- Optional: `WGOCTOPUS_SSH_KEEPALIVE_INTERVAL` (15), `WGOCTOPUS_SSH_KEEPALIVE_COUNT` (2) and
  `WGOCTOPUS_SSH_WATCHDOG_INTERVAL` (30, 0 disables) tune the persistent per-node SSH
  connections; `PULL_LISTEN` for pull-mode agents, OIDC settings,
  `WEB_COOKIE_SECURE` when served over HTTPS.

## Bot (optional)

Env: `BOT_TOKEN` (Telegram), `ORCH_URL` (orchestrator base URL), `ORCH_TOKEN`
(the orchestrator API token) and `BOT_INSTANCE`, which must match an instance
name defined in the orchestrator.

## Backups

**Warning:** back up the master key (`master.key` or your supplied key; `export-key` writes a copy) **separately** from the SQLite database, but keep both. A database backup alone cannot be decrypted, and a key alone is useless without it. The DB
cannot be decrypted without the key, and the key alone is useless without the DB.
