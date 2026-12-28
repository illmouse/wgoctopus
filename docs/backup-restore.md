# Backup and Restore

Status: this guide covers the online backup command and manual restore procedure.
The restore drill is documented below but **has not been executed yet**;
run it before relying on these backups in production.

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
   verifies the canary. A missing key fails with "no master key is available"; a wrong
   key fails with "master key does not match the database". Both are actionable and
   must be fixed before proceeding.

6. **Verify health and decryption.** `GET /healthz` must return
   `{"status":"ok"}`. The successful key load already proves that the stored DEK and
   canary decrypt. For an end-to-end check, open the restored API/UI and read a record
   that contains encrypted material (for example a node detail or a stored SSH key) with
   the isolator still in place; do not trigger reconcile, provisioning, or agent updates.

7. **Promote or roll back.** Only after verification, stop the live orchestrator, move
   the restored database and key into the production paths with the original ownership
   and modes, and start the matching image. Restoring an older snapshot may lose audit
   events and desired-state changes made after it; reconcile from the restored state.

The live database is never modified by the backup command, so a copy taken before an
upgrade plus the matching old image is the rollback unit.

## Restore drill (pending)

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
