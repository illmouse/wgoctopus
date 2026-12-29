# Backup and Restore

Status: this guide covers online backups, isolated manual restore drills, and experimental recovery.
The [synthetic restore drill](issue29-synthetic-restore-drill.md) passed using
an in-process recovery API; it did not test a container or a real service restart.
The operational production restore drill below remains **pending**; run it before
relying on these backups in production.

Scope: the single-process orchestrator with a SQLite database
(`WGOCTOPUS_DATABASE_URL`, default `sqlite:///./wgoctopus.db`). The backup command
refuses in-memory and non-SQLite databases. SQLite is the only supported store.

The [storage and recovery requirements](architecture.md#storage-and-recovery)
call for regular snapshots and recovery from a default backup location when
startup fails. The manual procedure does not imply automatic recovery on startup.
A startup error alone does not prove corruption: check the path, permissions and matching key before
restoring.

## What must be captured

Two separate artefacts make up a recoverable deployment:

1. **The database snapshot** — desired state, users, events, node revision history,
   and every secret encrypted with the data key (DEK), including the wrapped DEK and
   its canary in `crypto_keys`.
2. **The master key (KEK)** that unwraps the DEK. It is *not* stored in the database.
   Without it the encrypted columns in the snapshot cannot be read; the rest of the
   database alone is not a recoverable deployment.

Event retention does not change the backup procedure: a snapshot contains the
events present at backup time plus `event_summary` (folded pruned counts and the
latest pruned timestamps), so restored metric totals stay monotonic. Pruning
never reads or rewrites the master key or the backup files.

The generated default `<data_dir>/master.key` is a file next to the database and is
not part of a single-file SQLite backup. Export it explicitly and store it separately
from database backups.

## Automatic backups

The single-process orchestrator takes an online snapshot at startup and then after
each interval (default 86400 seconds). `WGOCTOPUS_BACKUP_INTERVAL_SECONDS` sets
a positive finite interval in seconds; changes require a restart. Failures are
logged without exception details or paths and retried at the next interval.
The worker stops with the application; there is no backup while it is down.

`WGOCTOPUS_BACKUP_DIR` selects the destination directory. By default it is
`backups` under `WGOCTOPUS_DATA_DIR`, or under the database directory if that
variable is unset. In the container default this is `/var/lib/wgoctopus/backups`
on the application volume. Ensure the orchestrator user can create directories,
write and remove files there, and restrict directory access: snapshots contain
sensitive data and are mode 0600. Existing directory permissions are not changed.
The three newest successfully published managed copies are retained; unrelated
files are not removed. Use a trusted directory on a filesystem that supports
hard links, advisory locking and directory `fsync`. The worker syncs every parent
of the resolved backup directory on each run, including retries after interrupted
directory creation. It needs permission to open those directories for reading.

The worker verifies and syncs the snapshot privately, then links it as a hidden
`.ready` file and syncs the directory **before** linking the public `.db` name.
It syncs the public entry before removing `.ready`, then syncs that removal before
pruning. A failure can temporarily leave extra copies. On the next run, under the
lock, the worker discards unfinished temporary and `.pending` files and completes
publication for any surviving `.ready` file. It accepts an existing final name only
if it points to the same inode; a conflict stops the run without overwriting either
file. Recovery never rolls back a public snapshot. Copy only `wgoctopus-*.db`
files and leave hidden worker files alone.

The default shares the application volume: losing that volume loses both the
database and its local backups. Copy snapshots to a separately protected volume
or backup system, and store the matching master key separately as described below.

## Taking a backup

Run as the orchestrator's user (or any user that can read and write the live SQLite
file), preferably writing to a different volume:

```bash
wgoctopus-orch backup \
  --db "$WGOCTOPUS_DATABASE_URL" \
  --out "/secure/backups/wgoctopus-$(date -u +%Y%m%dT%H%M%SZ).db"
```

What the command does:

- Opens the existing SQLite file read/write in URI mode `rw`; a missing path is an
  error and is never created.
- Copies through SQLite's online backup API, so the snapshot is consistent while the
  orchestrator is running: committed WAL frames are included, uncommitted transactions
  are not.
- Writes a temporary file in the destination directory, fsyncs it, then installs it
  atomically. The result is a single-file database (`journal_mode=DELETE`) with mode
  `0600`.
- Refuses to overwrite an existing destination unless `--force` is passed; refuses the
  live database itself and its live `-wal`/`-shm`/`-journal` sidecars as the destination.
- Refuses a symlink destination (it is never followed, including with `--force`).
- Refuses to write next to stale SQLite sidecars for the destination
  (`snapshot.db-wal`, `-shm`, `-journal`), even with `--force`, because pairing the new
  snapshot with an old WAL/rollback file can corrupt it; remove or move those files
  deliberately first.
- Runs `PRAGMA integrity_check` before installing the snapshot and prints the schema
  version (`alembic_version`), so a truncated or corrupt copy is not reported as
  success.
- Does **not** read, print, or embed the master key.

The online copy holds a read snapshot for a short time. It does not run migrations or
change the live database. The manual command can also be run by an external
backup system.

### Capturing the master key

Find the effective key source in this order:

1. `WGOCTOPUS_MASTER_KEY` (inline, wins over everything);
2. `WGOCTOPUS_MASTER_KEY_FILE`;
3. `<data_dir>/master.key`, where `<data_dir>` is `WGOCTOPUS_DATA_DIR` or, by default,
   the directory containing the SQLite file.

Export the effective key once and keep it in a separate secret store/volume:

```bash
wgoctopus-orch export-key \
  --db "$WGOCTOPUS_DATABASE_URL" \
  --out "/secure/keys/master.key.bak"
```

`export-key` writes mode `0600` and refuses to overwrite without `--force`; `--stdout`
is available for piping into a secret manager. Store the key **apart** from the database
snapshots (different system, volume, account, or credentials). An archive containing
both gives up the main protection of envelope encryption.

After `rotate-master-key` or `rotate-keys`, take a fresh key export. Older snapshots
still need the key that was active when they were taken, so retain key versions
together with the snapshots they unlock.

## Startup failure without the service

Stop automatic restarts and all database consumers. Preserve the database and its
WAL, SHM and journal files together; do not delete, overwrite or initialize them.
Check the configured SQLite URL, mounts, access permissions and available space.
A migration or master-key failure does not establish database corruption. A failed
SQLite quick check is evidence of corruption; an interrupted check is inconclusive.
Use the original master key, not a newly generated replacement.

Fresh auto-init publishes the migrated database before creating the default key.
If key creation fails, startup stops with a key error, but a database may already
exist; depending on where failure occurred, key files or other artifacts may remain.
Stop restarts and securely preserve and inspect the database, its sidecars, and all
key files (including `master.key.new`) before changing permissions or retrying. Do
not print key contents. Confirm the database state and matching key; do not assume
an existing database is empty or replace a key. Correct access only after inspection,
then retry with the appropriate original key if needed. Default key creation uses
exclusive creation and does not automatically overwrite an existing key. This
sequence is not an atomic database-and-key initialization.

The startup log reports literal IP and localhost recovery destinations, but withholds
other hostnames and configured paths because they may contain secrets. A wildcard listener is a bind
address, not a browser destination: connect through an authorized local address or
secure tunnel. If the listener does not start, inspect the service configuration:
`WGOCTOPUS_RECOVERY_BACKUP_DIR` takes precedence over `WGOCTOPUS_BACKUP_DIR`; the
default is `backups` in `WGOCTOPUS_DATA_DIR`, or beside the SQLite database.
Scheduled backups use `WGOCTOPUS_BACKUP_DIR` or that default. Relative paths are
relative to the service working directory. Manual backups can be elsewhere.
Authenticated `GET /status` returns absolute lexical paths in `recovery_backup_directory`
and `scheduled_backup_directory`. These can differ and do not prove a backup exists.
Paths may contain secrets; use a protected connection and do not share the response.
If recovery cannot start, inspect service settings and the working directory offline.

Direct ASGI `create_app` factory startup does not select or launch isolated recovery;
startup errors abort the application. Automatic recovery selection and listener
diagnostics are provided by the module entry point. For direct factory deployments,
use the offline procedure or explicit recovery command.
Find a matching snapshot and separately stored key, then follow the isolated
restoration procedure below. Do not copy a snapshot over the live database.

## Restoring

Restore to an **offline or isolated destination** first. Never copy a snapshot over a
running database, and do not start a restored copy against the live nodes unless that is
the deliberate cutover.

1. **Select a matching pair.** Choose the database snapshot and the master key that was
   active when it was taken. If checksums were stored with them, verify those first.
2. **Stage the database.** Stop the orchestrator, or use a separate host/container.
   Copy the snapshot to a new path, then restrict it:

   ```bash
   install -d -m 0700 /srv/wgoctopus-restore
   install -m 0600 /secure/backups/wgoctopus-<timestamp>.db /srv/wgoctopus-restore/wgoctopus.db
   ```

   Ensure the target directory has no `wgoctopus.db-wal`, `-shm`, or `-journal` left
   from another database; SQLite could apply that stale state to the restored file.

3. **Stage the key.** Either keep it outside the data directory and point
   `WGOCTOPUS_MASTER_KEY_FILE` at it, or install it as
   `/srv/wgoctopus-restore/master.key` with mode `0600`. Do not set a different
   `WGOCTOPUS_MASTER_KEY` at the same time — the inline value wins and will cause a
   mismatch.

4. **Check integrity and schema version.**

   ```bash
   sqlite3 /srv/wgoctopus-restore/wgoctopus.db "PRAGMA integrity_check;"
   sqlite3 /srv/wgoctopus-restore/wgoctopus.db "SELECT version_num FROM alembic_version;"
   ```

   `integrity_check` must return `ok`. Compare the schema version with the migration
   head shipped by the orchestrator image. Migrations are forward-only: an old snapshot
   with a new image is migrated forward on start; a snapshot newer than the image cannot
   be downgraded. For a rollback, restore the snapshot that matches the old image.

5. **Start the restored copy in isolation.** Disable reconciler/alert side effects and
   bind to localhost, for example:

   ```bash
   WGOCTOPUS_DATABASE_URL="sqlite:////srv/wgoctopus-restore/wgoctopus.db" \
   WGOCTOPUS_DATA_DIR="/srv/wgoctopus-restore" \
   WGOCTOPUS_API_HOST="127.0.0.1" \
   WGOCTOPUS_API_PORT="18080" \
   WGOCTOPUS_RECONCILER_ENABLED="false" \
   WGOCTOPUS_ALERTS_ENABLED="false" \
   WGOCTOPUS_PULL_LISTEN="" \
   wgoctopus-orch
   ```

   On start the orchestrator runs migrations, loads the master key, unwraps the DEK and
   verifies the canary. A missing or wrong key prevents normal operation and must be fixed before proceeding.

6. **Verify health and decryption.** `GET /healthz` must return
   `{"status":"ok"}`. The successful key load already proves that the stored DEK and
   canary decrypt. For an end-to-end check, open the restored API/UI and read a record
   that contains encrypted material (for example a node detail or a stored SSH key) with
   the isolator still in place; do not trigger reconcile, provisioning, or agent updates.

7. **Do not promote this drill automatically.** Manual copies do not establish quarantine,
   and there is no automatic fleet comparison. Restoring an older
   snapshot can lose events and desired state; investigate remote state and follow an
   independently authorized cutover procedure.

The live database is never modified by the backup command, so a copy taken before an
upgrade plus the matching old image is the rollback unit.

## Operational production restore drill (pending)

Run this before production, on a disposable instance or a copy of real data:

- [ ] Take a fresh `wgoctopus-orch backup` and `export-key` from the source.
- [ ] Restore both into a new directory; confirm `PRAGMA integrity_check` is `ok`.
- [ ] Start with the matching image and key; confirm `/healthz` is `ok` and a known
      encrypted record decrypts.
- [ ] Start once with a deliberately wrong key; confirm startup is refused with the
      mismatch message and no key is generated over the data.
- [ ] Record the date, image tag, schema version, and key fingerprint, and the result.

## Failure modes and permissions

| Symptom | Meaning / action |
| --- | --- |
| `SQLite database not found ... refusing to create it` | Wrong `--db` or `WGOCTOPUS_DATABASE_URL`; fix the path. |
| `the destination is the live database` | `--out` points at the source; choose another file. |
| `the destination is a live SQLite sidecar` | `--out` points at the source's `-wal`, `-shm`, or `-journal`; choose another file. |
| `already has SQLite sidecar files` | Remove or move the stale `-wal`/`-shm`/`-journal` files before writing a new snapshot. `--force` does not bypass this. |
| `the destination is a symbolic link` | Choose a regular file path; symlinks are never followed. |
| `<path> exists; pass --force` | The destination is already present; move it away or use `--force` deliberately. |
| `backup integrity check failed` | The copy is corrupt; discard it and retry from the live source. |
| `online backup supports SQLite only` | Check that the source is the intended on-disk SQLite database. |
| `master key does not match the database` | Wrong/old key for this snapshot; supply the key captured with it. |
| `no master key is available` | Place `master.key` in the data directory or set `WGOCTOPUS_MASTER_KEY_FILE`. |

Backup files and key files are `0600`; keep the containing directories `0700` or
restricted to the service account. Backups inherit the security of their storage:
encrypt the storage/volume if the snapshot leaves the host, because the database still
contains encrypted secrets whose key is stored elsewhere.

## Isolated recovery API (experimental)

Run `wgoctopus-orch recovery-api --backup-dir /secure/backups --revision 0038_handoff_management_user` on an isolated host. The separate process listens only on loopback; it does not start normal API workers. Use a private trusted backup directory and secure stdout. The random bearer token is printed once and expires after 900 seconds by default (`--ttl` accepts 1-3600). Stop the process after use; never expose its port on an untrusted network.

Authenticate with `Authorization: Bearer <token>`. `GET /status` reports key and restore availability; without a key validation returns 503 until the key is configured and recovery restarted. `GET /backups` lists at most 256 entries. `POST /validate/local/{name}` validates a local snapshot; `POST /validate/upload` accepts raw snapshot bytes, not multipart. Both cap files at 64 MiB, stage a private copy, and check SQLite integrity, the exact supplied revision, required application model tables and columns, foreign-key data consistency, and the master-key canary. Local snapshots with SQLite sidecars are rejected. Supply the actual migration head of the installed version and use a stable standalone backup. Validation is not a full schema audit and does not establish that remote nodes match the snapshot.

Before restoring, verify `WGOCTOPUS_DATABASE_URL`, stop external SQLite clients and inhibit their automatic restarts. The app cannot detect or fence them. Read `GET /status`, then send `X-Restore-Maintenance: external-clients-stopped` with the bearer token (missing acknowledgement: 428). Use `POST /restore/local/{name}` or `POST /restore/upload` with raw bytes. These routes require the installed migration head and effective configured key. They validate and publish the same private read-only stage under exclusive cooperative locks; an earlier validation request does not authorize a later restore.

Success revokes the token. After sending the response, the server drains and re-executes into isolated recovery with a fresh token and `quarantined: true`. Normal workers and further API restores remain disabled. If interrupted, inspect the journal and quarantine before retrying.

## Experimental restore transaction: post-restore quarantine

Stop all external SQLite clients first. Use a single instance on trusted local storage with working flock, atomic rename and fsync. The locks are cooperative; they cannot detect or stop arbitrary clients. Keep the entire database directory persistent, not only the SQLite file.

A pending `<db>.restore.json` blocks normal startup until offline recovery completes. Before removing WAL/SHM or publishing the snapshot, the transaction persists `<db>.restore.quarantine` with the restore ID and snapshot digest. Replay re-establishes the marker. Successful completion removes only the journal. Normal application startup and guarded CLI access remain blocked, even across restarts. Do not delete the marker or move the database away from it.

A matching key and valid SQLite snapshot do not prove remote state: an old snapshot can omit nodes or differ from their current configuration. The application cannot establish fleet completeness. An authorized operator decides when to accept this risk; no inventory or per-node confirmation is required. In isolated recovery, obtain the current temporary stdout bearer token, inspect `GET /status`, then send authenticated `POST /quarantine/release` with `X-Confirm-Quarantine-Release: accept-stale-snapshot-risk`. The token is revoked after success and the server drains and re-executes. Normal automatic remote operations may resume after restart. A pending restore journal or fresh-init marker prevents release. Protect stdout and access to the recovery interface; token holders can authorize release. Do not manually remove the marker.

Release persists an empty `<db>.restore.release-pending` guard before unlinking the quarantine marker. Either file blocks normal startup. After interruption, keep maintenance in effect, check storage errors and repeat the same authenticated confirmation with the current token. Startup never completes release automatically. Retry syncs the directory even if the marker is already absent. Only then can guard removal commit release. A crash after that point can leave release committed without a response or bring the guard back. A final directory sync error triggers an attempt to restore the guard and returns failure, not a restart. If storage also prevents re-arming, inspect offline before restarting. Never delete either file manually.


### Startup selection (experimental)

The service entry point checks SQLite, runs enabled migrations and tests the normal database connection before constructing the normal app. Missing, empty, corrupt or incompatible databases, SQLite open/I/O failures and migration SQL or constraint failures select the recovery server instead. Normal workers do not start. Recovery does not automatically install a backup or generate a key. The startup locks are released before serving so authorized recovery operations can acquire exclusive maintenance. Preserve the database and sidecars and investigate storage and migration compatibility before restoring.

Ownership conflicts, unsafe paths, SQLite busy/locked, permission or disk-full errors, invalid configuration and unrelated application errors are not recovery triggers. Resolve those failures separately. Direct ASGI embedding and CLI maintenance commands do not launch a fallback server.

Recovery uses the effective normal master key configuration; if absent, authenticated `GET /status` reports it and validation returns 503. Configure the existing key and restart recovery to validate. The backup directory defaults to `WGOCTOPUS_RECOVERY_BACKUP_DIR`, then `WGOCTOPUS_BACKUP_DIR`, then `backups` in the data directory. The expected revision is the installed migration head. Optional `WGOCTOPUS_RECOVERY_HOST` (default `127.0.0.1`) and `WGOCTOPUS_RECOVERY_PORT` (default 18080) and `WGOCTOPUS_RECOVERY_TTL` (default 900 seconds) have the same limits as `recovery-api`. Protect stdout, which contains the token. Quarantine release requires explicit authenticated operator confirmation as described above.

### SQLite consumer contract

Restore and recovery require exclusive maintenance. Stop all consumers first,
including non-cooperating SQLite tools. The shared barrier uses local flock,
not distributed fencing. Keep sidecars in place in trusted directories.
External import readers open SQLite read-only without a maintenance sidecar. They reject
the configured live database and its aliases; use a separate source file.

Use `db.make_engine` and a plain, directly bound `sessionmaker`. Each physical
connection takes a shared lease before opening SQLite and releases it after
close. NullPool avoids retaining idle handles; disposal alone does not close
checked-out connections. Always close sessions and results explicitly.

The API owns a `db.consumer_scope(factory)` for its entire lifespan, even for
injected factories, but does not migrate or dispose borrowed engines. Independent
workers must enter that scope before building the reconciler or SSH transport,
stop and await all work and close SSH pools before leaving it, then dispose any
owned engine. Use a dedicated factory per scope. Do not rebind, customize session
routing, fork, or reuse workers outside their scope. Lower-level components are
not standalone entry points. A scope is a caller contract, not a task supervisor.

### Explicit empty installation

Prefer the explicit action below. For an intentionally empty installation only, `WGOCTOPUS_AUTO_INIT=true` with automatic migration enabled stages the first migration privately and publishes without replacement. Disable it after installation. An existing file, even zero length, is never treated as missing. A failed staged migration does not publish a database and its recovery session does not offer `/fresh-init`. Correct the cause and restart with auto-init unset before requesting an explicit empty installation.

Only startup recovery for a missing database offers `fresh_init_available` in authenticated `/status`. Check mounts and backups first: this creates empty state, not a restore. Stop all external clients and inhibit restarts. Send authenticated `POST /fresh-init` with both `X-Restore-Maintenance: external-clients-stopped` and `X-Confirm-Fresh-Init: create-empty-database`. Standalone `recovery-api` does not offer this action.

The data directory must already exist. The effective master key is reused or a new `master.key` (0600) is installed before publishing the validated database. Neither publication replaces a file. Success revokes the token and requests normal restart without setting `WGOCTOPUS_AUTO_INIT`. Back up the key separately.

An interrupted transaction can leave `<database>.fresh-init`, private staging files (including `.fresh-key-*`), or published files. The marker blocks cooperative startup (even auto-init) and restore. Keep maintenance in effect, preserve all files securely and verify database integrity, revision and matching key offline before resolving the marker. Never blindly delete it or retry.


The orchestrator image overrides startup recovery to listen on `0.0.0.0:8080`, matching its normal container port. Restrict published ports and network access to trusted operators; for remote access use TLS terminated by a trusted proxy or an encrypted tunnel. Recovery itself serves plain HTTP. Protect the one-time log token: holders can perform privileged recovery actions until expiry or revocation; keep logs private. Override `WGOCTOPUS_RECOVERY_HOST` and `WGOCTOPUS_RECOVERY_PORT` if needed and align port publication. Standalone `recovery-api` remains loopback-only. `/livez` reports process liveness in normal service and recovery, and is used by the image healthcheck. `/readyz` returns 503 during recovery; use it for normal-service traffic readiness, not restart decisions. `/healthz` remains normal-service-only. A stopped or unresponsive process still fails liveness; configure external supervisors accordingly.

### Standalone recovery page

When the isolated recovery listener is running, open `/recovery` over a
protected TLS connection or tunnel. Enter the short-lived token printed on the
server console; the page keeps it only in memory. Configure the master key on
the server, not in the browser. Choose a published server backup or upload a
snapshot and validate it. Before restore, stop external SQLite clients and
inhibit their restarts, then explicitly confirm maintenance. Restore validates
again and restarts into quarantine. Reconnect using the new token and explicitly
release quarantine only after accepting the stale-snapshot risk. For a missing
database, empty initialization is a separate action with its own confirmation.
If a destructive operation loses its connection or reports uncertain durability,
keep maintenance in effect and inspect server state offline before retrying.

An offline import can create `master.key` before its database transaction finishes.
If initialization or commit reports an error, the commit outcome can be ambiguous:
retain the key and inspect the database and matching backups before retrying or
performing recovery. Do not delete the key on the assumption that the database
transaction rolled back; it may already be needed to decrypt committed data.


### Uncertain offline import commit

If an import reports `UNKNOWN:COMMIT_OUTCOME_UNKNOWN` (exit code 1), the
destination commit may have succeeded despite the error. Do not retry immediately
and do not assume the transaction rolled back. Keep the service stopped and inspect
the destination database offline, including the imported instance, peers and events,
before deciding whether a retry is safe. Preserve the database and matching key
material while investigating. Duplicate name or port rejection is not a substitute
for checking the complete imported state.
