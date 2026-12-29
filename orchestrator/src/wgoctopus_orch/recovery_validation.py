"""Read-only preflight for a privately staged, single-file SQLite snapshot.

This is not a restore mechanism. The caller must stage an immutable copy and
ensure no process can change it during validation and subsequent publication.
"""

import re
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from .backup import SIDECAR_SUFFIXES
from .keystore import KeyUnwrapError, _unwrap
from .db import upgrade_to_head


class SnapshotValidationError(RuntimeError):
    """A snapshot cannot be verified for recovery."""


class SnapshotKeyVerificationError(SnapshotValidationError):
    """Snapshot key verification failed."""


def _table_ddl(sql):
    # Batch migrations emit table constraints in hash-dependent order. Keep
    # complete clauses to retain CHECK, collation, and conflict semantics.
    start = sql.index('(')
    depth, quote, clauses, begin = 0, None, [], start + 1
    i = start
    while i < len(sql):
        char = sql[i]
        if quote:
            if char == quote:
                if i + 1 < len(sql) and sql[i + 1] == quote and quote != ']':
                    i += 1
                else:
                    quote = None
        elif char in ("'", '"', '`', '['):
            quote = ']' if char == '[' else char
        elif char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            if depth == 0:
                clauses.append(sql[begin:i].strip())
                break
        elif char == ',' and depth == 1:
            clauses.append(sql[begin:i].strip())
            begin = i + 1
        i += 1
    if depth or quote or i == len(sql):
        raise ValueError('invalid table DDL')
    columns, constraints = [], []
    for clause in clauses:
        if re.match(r'^(?:CONSTRAINT|PRIMARY\s+KEY|UNIQUE|CHECK|FOREIGN\s+KEY)\b',
                    clause, re.IGNORECASE):
            constraints.append(clause)
        else:
            columns.append(clause)
    return sql[:start].strip(), tuple(columns), tuple(sorted(constraints)), sql[i + 1:].strip()


def _schema(db):
    rows = db.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    return [(kind, name, table, _table_ddl(sql) if kind == 'table' else sql)
            for kind, name, table, sql in rows]


def _trusted_schema():
    with tempfile.TemporaryDirectory(prefix='wgoctopus-schema-') as directory:
        path = Path(directory) / 'schema.db'
        upgrade_to_head(f'sqlite:///{path}')
        with closing(sqlite3.connect(path)) as db:
            return _schema(db)


def validate_snapshot(path: Path, master_key: bytes, *, expected_revision: str) -> None:
    """Check integrity, exact revision and the active wrapped-key canary.

    Schema DDL must match a freshly migrated database. Legacy snapshots
    without exactly one active envelope key cannot prove key ownership and are
    rejected. No migration or writes are performed.
    """
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise SnapshotValidationError("snapshot must be a regular file")
    if any(Path(str(path) + suffix).exists() or Path(str(path) + suffix).is_symlink()
           for suffix in SIDECAR_SUFFIXES):
        raise SnapshotValidationError("snapshot must not have SQLite sidecars")
    try:
        with closing(sqlite3.connect(
            f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True
        )) as db:
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise SnapshotValidationError("snapshot integrity check failed")
            revisions = db.execute("SELECT version_num FROM alembic_version").fetchall()
            if revisions != [(expected_revision,)]:
                raise SnapshotValidationError("snapshot schema revision is unsupported")
            if _schema(db) != _trusted_schema():
                raise SnapshotValidationError("snapshot application schema is incompatible")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise SnapshotValidationError("snapshot foreign key check failed")
            rows = db.execute(
                "SELECT version, wrapped_dek, canary FROM crypto_keys WHERE is_active = 1"
            ).fetchall()
            if len(rows) != 1:
                raise SnapshotValidationError("snapshot must have exactly one active key")
            version, wrapped_dek, canary = rows[0]
            _unwrap(SimpleNamespace(version=version, wrapped_dek=wrapped_dek, canary=canary),
                    master_key)
    except KeyUnwrapError:
        raise SnapshotKeyVerificationError("snapshot key could not be verified") from None
    except SnapshotValidationError:
        raise
    except (sqlite3.Error, OSError, RuntimeError, TypeError, AttributeError, ValueError):
        raise SnapshotValidationError("snapshot or master key could not be verified") from None
