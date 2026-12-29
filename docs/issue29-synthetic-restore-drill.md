# Issue 29 synthetic restore drill

Run from `orchestrator` with the development dependencies installed:

```sh
.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_issue29_synthetic_drill.py
```

The test uses pytest's temporary directory and a newly generated test key, never a
production database or key. It migrates a synthetic database to the actual Alembic
head, initializes the normal envelope keystore from the configured key file,
stores an ordinary setting and an encrypted synthetic SSH secret, and creates a
#28 online SQLite snapshot. An in-process recovery API validates and restores it
into a separate synthetic corrupt target. It checks integrity, foreign keys,
revision, ordinary data, canary and decrypted secret, preserved target copy, and
unchanged source, snapshot and key. Wrong-key validation and corrupt upload are
rejected. It checks token revocation, restart callback and quarantine marker.

Result on this checkout: the drill and related recovery API, validation and
transaction tests passed (56 tests). The first drill run exposed a test assertion
that looked for the preserved original at the wrong directory level; the
assertion was corrected and the tests rerun.

This is not a production restore or fleet reconciliation. The drill uses an
in-process HTTP client and a restart callback rather than a real server restart;
it does not prove service readiness or remote-node consistency. Quarantine remains in effect until an authorized operator explicitly accepts the
stale-snapshot risk and releases it using the [recovery procedure](backup-restore.md). It does not test all
possible corruption, storage failures, uncooperative clients, or a full service
restart. Never delete or bypass quarantine based on this result.
