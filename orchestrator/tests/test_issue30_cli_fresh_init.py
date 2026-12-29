import errno

import pytest

from wgoctopus_orch import db, ownership, restore_transaction, startup_recovery


def test_cli_failed_initialization_cleans_stage_and_releases_reservation(tmp_path, monkeypatch):
    path = tmp_path / 'live.db'
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')

    def fail(url, **kwargs):
        assert not path.exists()
        with pytest.raises(ownership.OwnershipBusy):
            restore_transaction._reserve_missing(path)
        raise RuntimeError('migration failed')

    monkeypatch.setattr(startup_recovery, '_upgrade_and_open', fail)
    with pytest.raises(RuntimeError, match='migration failed'):
        with db.cli_engine(f'sqlite:///{path}'):
            pytest.fail('must not open')
    assert not path.exists()
    assert not list(tmp_path.glob('tmp*'))
    with restore_transaction._reserve_missing(path):
        pass


def test_cli_publication_collision_preserves_arriving_file(tmp_path, monkeypatch):
    path = tmp_path / 'live.db'
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    publish = restore_transaction._publish_missing

    def collide(stage, target):
        target.write_bytes(b'other owner')
        publish(stage, target)

    monkeypatch.setattr(restore_transaction, '_publish_missing', collide)
    with pytest.raises(OSError) as exc:
        with db.cli_engine(f'sqlite:///{path}'):
            pytest.fail('must not open')
    assert exc.value.errno == errno.EEXIST
    assert path.read_bytes() == b'other owner'
    assert not list(tmp_path.glob('tmp*'))
    with ownership.acquire(f'sqlite:///{path}'):
        pass


@pytest.mark.parametrize('kwargs', [{'migrate': False}, {'owned': True}])
def test_cli_missing_requires_migration_and_reservation(tmp_path, kwargs):
    path = tmp_path / 'live.db'
    with pytest.raises(ownership.OwnershipError):
        with db.cli_engine(f'sqlite:///{path}', allow_init=True, **kwargs):
            pytest.fail('must not open')
    assert not path.exists()


def test_cli_successful_initialization(tmp_path):
    path = tmp_path / 'live.db'
    with db.cli_engine(f'sqlite:///{path}', allow_init=True) as engine:
        with engine.connect() as conn:
            assert conn.exec_driver_sql('select version_num from alembic_version').scalar() == db.migration_head()
    assert path.exists()
