import pytest

from wgoctopus_orch import api, ownership, restore_transaction, startup_recovery


@pytest.mark.asyncio
async def test_failed_migration_leaves_no_live_database(tmp_path, monkeypatch):
    path = tmp_path / 'factory.db'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{path}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')

    def fail(stage_url, **kwargs):
        assert not path.exists()
        with pytest.raises(ownership.OwnershipBusy):
            restore_transaction._reserve_missing(path)
        raise RuntimeError('migration failed')

    monkeypatch.setattr(startup_recovery, '_upgrade_and_open', fail)
    app = api.create_app()
    with pytest.raises(RuntimeError):
        async with app.router.lifespan_context(app):
            pytest.fail('startup must fail')
    assert not path.exists()
    with restore_transaction._reserve_missing(path):
        pass


@pytest.mark.asyncio
async def test_factory_rejects_competing_reservation(tmp_path, monkeypatch):
    path = tmp_path / 'factory.db'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{path}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    app = api.create_app()
    with restore_transaction._reserve_missing(path):
        with pytest.raises(RuntimeError):
            async with app.router.lifespan_context(app):
                pytest.fail('startup must fail')
        assert not path.exists()
