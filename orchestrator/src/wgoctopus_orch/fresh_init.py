import os
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet

from . import db, keystore, ownership
from . import restore_transaction as tx
from .recovery_validation import validate_snapshot


def _build(stage, key, revision):
    stage.touch(mode=0o600, exist_ok=False)
    url = f'sqlite:///{stage}'
    db.upgrade_to_head(url)
    engine = db.make_engine(url)
    try:
        # Avoid registering process-global crypto or generating a live key.
        with db.make_session_factory(engine).begin() as session:
            session.add(keystore._new_row(Fernet.generate_key(), key))
    finally:
        engine.dispose()
    tx._single(stage)
    validate_snapshot(stage, key, expected_revision=revision)
    with stage.open('rb') as stream:
        os.fsync(stream.fileno())


def initialize(database: Path, expected_key: bytes | None, revision: str):
    with tx._maintenance(database, True) as (live, journal, verify):
        ownership.check_journal(live)
        directory = keystore.data_dir_for(f'sqlite:///{live}').resolve(strict=True)
        target = directory / keystore.KEY_FILE_NAME
        marker = ownership.init_marker(live)

        def check_key(expected):
            tx._require(not tx._exists(tx._adj(target, keystore.NEW_SUFFIX)))
            if tx._exists(target):
                tx._regular(target)
            found = keystore.find_kek(directory)
            tx._require((found[0] if found else None) == expected, 'master key changed')

        def check_missing():
            verify()
            tx._require(not tx._exists(live) and not tx._exists(journal))
            tx._require(not tx._exists(ownership.quarantine_path(live)))
            tx._no_sidecars(live)

        check_missing()
        check_key(expected_key)
        tx._require(live != target and revision == db.migration_head())
        # Marker survives failure and fences startup and restore until offline review.
        marker.mkdir(mode=0o700)
        tx._sync(live.parent)
        key = expected_key or Fernet.generate_key()
        with tempfile.TemporaryDirectory(dir=marker) as folder:
            stage = Path(folder) / 'database'
            _build(stage, key, revision)
            check_missing()
            check_key(expected_key)
            if expected_key is None:
                with tempfile.TemporaryDirectory(dir=directory, prefix='.fresh-key-') as keys:
                    staged_key = Path(keys) / 'key'
                    keystore.write_key_file(staged_key, key)
                    tx._publish_missing(staged_key, target)
                    tx._sync(directory)
            check_key(key)
            check_missing()
            tx._publish_missing(stage, live)
            tx._sync(live.parent)
        verify()
        check_key(key)
        validate_snapshot(live, key, expected_revision=revision)
        marker.rmdir()
        tx._sync(live.parent)
