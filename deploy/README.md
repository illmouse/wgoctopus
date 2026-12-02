# Deployment notes

This project ships no deployment manifests (Kubernetes, Compose, systemd, ...).
Deploy the way that suits your environment. A starting point for unattended
setup is [`bootstrap.example.yaml`](bootstrap.example.yaml); local setup is in
[`docs/dev.md`](../docs/dev.md).

## Images

`ghcr.io/illmouse/wgoctopus-orchestrator`, `-bot` and `-agent`. Tags:
`main-latest` (tip of main) and `v*` (releases).

## Orchestrator requirements

- Run a **single replica**: state is SQLite and must not be shared.
- Persistent data dir `/var/lib/wgoctopus` (SQLite DB).
- Listens on port 8080; health check at `/healthz`.
- Runs as non-root uid 10001; make the data dir writable by it.
- Required env (each also accepts a `_FILE` variant for secrets mounted as files):
  - `WGOCTOPUS_MASTER_KEY` (Fernet key)
  - `WGOCTOPUS_API_TOKEN` (shared with the bot as `ORCH_TOKEN`)
  - `WGOCTOPUS_WEB_ADMIN_PASSWORD`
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

**Warning:** back up the master key together with the SQLite database. The DB
cannot be decrypted without the key, and the key alone is useless without the DB.
