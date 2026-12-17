# Offline instance import

Import an AmneziaWG directory or wg-easy backup into the orchestrator database:

```sh
WGOCTOPUS_MASTER_KEY=<fernet-key> python -m wgoctopus_orch import amnezia \
  --source /path/to/backup --name imported --dry-run
WGOCTOPUS_MASTER_KEY=<fernet-key> python -m wgoctopus_orch import wgeasy \
  --source /path/to/backup --name imported --verify-wg0 /path/to/wg0.conf
python -m wgoctopus_orch import wgeasy --source /path/to/backup \
  --name imported --bot-db /path/to/bot.db --db /path/to/orchestrator.db
```

The wg-easy source database is opened read-only. `--db` accepts a SQLAlchemy
URL or SQLite path. A real import requires the orchestrator master key; a
dry-run uses a fresh temporary encryption key.

Every invocation prints a stable key/value report containing mode and kind,
instance settings and counts, warnings/problems, verification counts, a
rendered-state SHA-256, and result. Sensitive values (including imported
names, addresses and endpoint hosts) are redacted. Exit codes: `0` success,
`1` validation, verification or apply failure, `2` duplicate instance name or
listen port (also argparse's usage-error code).

Dry-run imports into a temporary SQLite database, renders and schema-validates
the state, then discards it without opening the destination database. A real
import commits the instance, peers, ownership records and events together in
one destination transaction; an apply or commit failure rolls it back.
`--verify-wg0` compares enabled source peers against IPv4 peer entries in a
WireGuard config; IPv6 entries are ignored. Review the counts, warnings and
checksum, verify the source backup independently, and run dry-run before
committing. The importer does not import nodes, placements, observed state,
or runtime configuration. It does not place instances on nodes. Place the
instance explicitly after import and before cutover.

wg-easy migration is IPv4-only: IPv6 addresses and routes are not migrated.
Client J/I, MTU and supported 3.x parameters inherit per-peer values, then
legacy user defaults, then interface values. DNS, allowed IPs and keepalive
per-client overrides are not imported and are reported as warnings. Existing
imports must be recreated from the backup to recover lost client overrides.
Import users before peers when using the legacy bot database.

## Amnezia directory imports

The source contains `config/config.json` and may include client profiles at
`config/server_peers/peer*.conf`. The JSON may have server and peers at the
root or in one container alongside unrelated metadata. Duplicate JSON keys are
rejected recursively. Unknown server, server-key, or junk parameters are
rejected; unknown client configuration parameters and duplicate `.conf`
parameters are rejected. Symbolic links in the source paths are rejected.

Each server peer must have one host route; multiple routes or subnet routes are
refused. Client profiles are matched by the public key derived from their
private key, and their server key, address and pre-shared key must agree.
Client address prefixes, DNS, MTU, allowed routes, endpoint, keepalive and
supported AWG parameters are retained. Multiple client interface addresses are
refused. Explicit client S/H fields must match values specified by the server;
client junk and CPS may differ. If a peer has no client private key, import
reports `PEER_NO_PRIVATE_KEY`; no replacement identity is generated and client
configuration cannot be rendered for that peer. Reports redact keys, passwords
and other sensitive imported values.

## Import a wg-easy database in the web UI

Administrators can import a `wg-easy.db` file from the **Instances** page
without using the CLI. The card takes an instance name and a real file picker;
**Preview** parses and validates the database without writing, while **Import
instance** requires an instance name and the confirmation checkbox and applies
the same parser, validation and instance service as `import wgeasy`. The upload is limited to
8 MiB, saved to a private temporary directory, and opened read-only as an
untrusted SQLite database; the temporary copy is removed after the request.
The instance and all peers are written in one transaction: a validation,
duplicate name/listen-port or database failure leaves no instance, peers or
events behind. Preview reports peer counts, parser warnings and validation
codes, never keys, addresses or raw rows; a successful import redirects to the
new instance and records a best-effort audit event with IDs and counts only.
Like the CLI, the web UI does not place the
instance on a node. The web form imports only `wg-easy.db`; legacy bot owner
mapping (`--bot-db`) remains a CLI-only option.

## Cutover checklist (preparation only)

Status: this is a **rehearsal checklist, not a record of a completed cutover**.
No import has been applied to the live database, nothing here was executed
against production, and the live steps are deferred to a separate change
window. Pair it with the backup/restore procedure in
[backup-restore.md](backup-restore.md); the restore drill there is still pending.
The importer never places an instance on a node, so placement and reconciliation
are explicit live steps.

### Preflight (before any write)

- [ ] Freeze writers for the window: agreed window and owner, bot/traffic paused,
      and no concurrent provisioning, placement or key rotation.
- [ ] Verify the source independently: `PRAGMA integrity_check` on a wg-easy
      SQLite backup, and the expected peer/instance inventory from the source.
- [ ] Take a fresh database snapshot and key export per
      [backup-restore.md](backup-restore.md); record the snapshot path, schema
      version, image tag and key source. Confirm `PRAGMA integrity_check` is `ok`.
- [ ] Confirm the target name and listen port are free. A duplicate name or port
      exits `2`, so check before the window rather than discovering it live.
- [ ] Confirm which master key the target database uses. A real import needs the
      matching `WGOCTOPUS_MASTER_KEY`/`WGOCTOPUS_MASTER_KEY_FILE`; a dry-run uses
      a fresh temporary key and proves nothing about the target key.
- [ ] Run the dry-run with the reviewed flags and archive its full report:
      mode/kind, instance settings, counts, warnings, verification counts,
      rendered-state SHA-256, result. Require exit `0` and no unexplained
      warnings.
- [ ] For wg-easy, run the same dry-run with `--verify-wg0` and compare enabled
      source peers with the IPv4 peer count (IPv6 is ignored by design).

```sh
WGOCTOPUS_MASTER_KEY=<fernet-key> python -m wgoctopus_orch import amnezia \
  --source /path/to/backup --name imported --dry-run
WGOCTOPUS_MASTER_KEY=<fernet-key> python -m wgoctopus_orch import wgeasy \
  --source /path/to/backup --name imported --verify-wg0 /path/to/wg0.conf --dry-run
```

### Rehearsal (offline copy, never live)

- [ ] Restore the latest snapshot and matching key into a throwaway directory
      (steps 1-4 in [backup-restore.md](backup-restore.md)); keep the live
      database untouched.
- [ ] Run the real import against the restored copy, not the live path. Use the
      same flags as the planned window and capture stdout:

```sh
WGOCTOPUS_MASTER_KEY=<fernet-key> python -m wgoctopus_orch import wgeasy \
  --source /path/to/backup --name imported --bot-db /path/to/bot.db \
  --db sqlite:////srv/wgoctopus-restore/wgoctopus.db
```

- [ ] Start the restored copy in isolation with reconciler and alerts disabled
      (step 5 in [backup-restore.md](backup-restore.md)); check `/healthz`,
      open the imported instance and verify peer counts, addresses and endpoint.
- [ ] Compare the rehearsal report with the dry-run: same counts, no new
      warnings, rendered-state SHA recorded. Record duration, schema version and
      warnings.
- [ ] Re-run the rehearsal from a fresh restore at least once to confirm the
      procedure is repeatable (the import itself is not idempotent by name).
- [ ] If legacy bot users are also in scope, rehearse
      `python -m wgoctopus_orch import-users --source /path/to/users.db --dry-run`
      and then the real run against the restored copy; keep it a separate
      go/no-go.

### Go/no-go

- [ ] Rehearsal report reviewed and accepted; dry-run and real report counts
      match the source inventory.
- [ ] Fresh verified snapshot + separate key export exist, and the rollback
      snapshot path, matching image and key are confirmed.
- [ ] Target name/port still free; no conflicting instance was created since
      preflight.
- [ ] The exact live command, flags, `--db` URL and master-key source are written
      down and reviewed; the operator knows that `--dry-run` must be removed for
      the live run.

### Live apply and reconciliation (only in the window)

- [ ] Apply the rehearsed command to the live database. Capture stdout, then
      check `result=ok`, exit `0`, counts and warnings.
- [ ] Verify the imported instance in the API/UI: settings, peers, encrypted
      material decrypts, and no node placement exists yet.
- [ ] Place the instance explicitly through the UI/API, reconcile it, and confirm
      the node reaches `IN_SYNC` with `applied_revision == desired_revision`
      before touching other nodes.
- [ ] Verify traffic and the rendered interface; check
      `wgoctopus_instances`, `wgoctopus_peers`, handshake and scrape metrics.
- [ ] Record the final report, snapshot path, schema version and image tag, then
      unfreeze writers/bot.

### Rollback

- [ ] Trigger rollback on any integrity or decryption failure, unexpected
      duplicate (exit `2`), invalid rendered state, missing peers, or a node that
      does not reconcile. Stop; do not hand-edit the database.
- [ ] Stop the orchestrator, restore the pre-window snapshot and the key that was
      active with it, start the matching image, and confirm `/healthz` plus a
      known encrypted record (steps 6-7 in [backup-restore.md](backup-restore.md)).
- [ ] The import has no undo command and does not place instances: a restore is
      the rollback unit. Events and desired-state changes made after the snapshot
      are lost; reconcile from the restored state and re-check the bot.

## Import a server `.conf` through the API

`POST /v1/instances/import` accepts `{"name":"wg0","config":"[Interface]..."}`.
The config must contain one server `[Interface]` with `Address` and
`ListenPort`; an omitted `PrivateKey` is generated and reported as a warning.
Peer sections may contain `PublicKey`, `AllowedIPs`, and `PresharedKey`.
JSON requests and multipart form uploads (`file` or `config`)
are supported; the configuration is limited to 256 KiB. Optional `address` and
`endpoint_host` fields override the parsed address and client endpoint. Keys are encrypted at
rest and never included in the response. Client-side peer private keys are not
imported by this endpoint; a config containing one is rejected.

## Legacy Telegram users

Import the old bot's `users.db` read-only with
`python -m wgoctopus_orch import-users --source /path/to/users.db [--dry-run] [--db URL]`.
Users, requests, and admin username history are imported transactionally and
idempotently. The key/value report contains counts only; invalid usernames or
Telegram ID conflicts abort the whole import. Dry-run validates then rolls
back. Exit codes are `0` success and `1` failure (`2` for usage errors).

### Native Amnezia server configuration

Amnezia import also accepts an explicit server `.conf` file or a directory containing
`awg0.conf` or `opt/amnezia/awg/awg0.conf` (relative to that directory), as produced
by the upstream server generator. A directory containing multiple recognized server
sources is rejected as ambiguous; select the server file explicitly when necessary.
Client profiles named `peer*.conf` are read from the source directory or its
`config/server_peers` directory and matched by derived public key. Server-only peers
retain their public identity but cannot provide a client private key.

This supports the upstream runtime server format, not every Amnezia application export.
Unknown settings, including runtime `PostUp`/`PostDown` hooks and client template
fields that cannot be represented, are rejected rather than silently discarded.
