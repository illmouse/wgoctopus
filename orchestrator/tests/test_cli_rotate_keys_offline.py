from wgoctopus_orch import keystore, ownership
from wgoctopus_orch.__main__ import _rotate_keys_command


def test_running_owner_blocks_before_migration(tmp_path, monkeypatch, capsys):
    from wgoctopus_orch import db

    path = tmp_path / 'database.db'
    path.touch()
    url = f'sqlite:///{path}'
    monkeypatch.setattr(db, 'upgrade_to_head', lambda *args: (_ for _ in ()).throw(AssertionError('migration')))
    with ownership.acquire(url):
        assert _rotate_keys_command('rotate-keys', ['--db', url, '--confirm']) == 1
    assert 'stop the API' in capsys.readouterr().err


def test_dry_run_and_confirm_hold_ownership(tmp_path, monkeypatch, capsys):
    from wgoctopus_orch import db

    path = tmp_path / 'database.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    events = []

    def check(event):
        try:
            ownership.acquire(url)
        except ownership.OwnershipBusy:
            events.append(event)
        else:
            raise AssertionError('ownership not held')

    class Engine:
        def dispose(self):
            check('dispose')

    from wgoctopus_orch import startup_recovery
    preflight_results = iter([True, False])
    monkeypatch.setattr(startup_recovery, 'verify_before_migration',
                        lambda url, *, crypto=None: (check('preflight'), next(preflight_results))[1])
    monkeypatch.setattr(db, 'migration_head', lambda: 'new_revision')
    monkeypatch.setattr(db, 'upgrade_to_head', lambda url: check('migration'))
    monkeypatch.setattr(db, 'make_engine', lambda url, **kwargs: Engine())
    monkeypatch.setattr(db, 'make_session_factory', lambda engine: object())
    monkeypatch.setattr(keystore, 'data_dir_for', lambda url: tmp_path)
    monkeypatch.setattr(keystore, 'rotation_report', lambda factory: {'auto_rotated': {'node_ssh_keys': 0}, 'manual_db': {}, 'manual_db_notes': {}, 'manual_external': []})
    monkeypatch.setattr(keystore, 'find_kek', lambda path: None)
    monkeypatch.setattr(keystore, 'rotate_master_key', lambda *a, **k: (check('master') or {'fingerprint': 'a', 'previous_source': 'file'}))
    monkeypatch.setattr(keystore, 'rotate_data_key', lambda *a: (check('data') or {'old_fingerprint': 'a', 'new_fingerprint': 'b', 'reencrypted': {}}))
    assert _rotate_keys_command('rotate-keys', ['--db', url]) == 0
    assert events == ['preflight', 'dispose']
    assert 'DRY RUN' in capsys.readouterr().out
    assert _rotate_keys_command('rotate-keys', ['--db', url, '--confirm']) == 0
    assert events == ['preflight', 'dispose', 'preflight', 'migration', 'master', 'data', 'dispose']
    assert 'rotate-ssh-key --all' in capsys.readouterr().out
    with ownership.acquire(url):
        pass
