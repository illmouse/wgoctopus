import pytest

from wgoctopus_orch import api, db, ownership, startup_recovery


@pytest.mark.asyncio
@pytest.mark.parametrize('failure', [None, 'load', 'manager'])
async def test_factory_holds_ownership_from_preflight_through_handoff(tmp_path, monkeypatch, failure):
    url = f'sqlite:///{tmp_path / "factory.db"}'
    db.upgrade_to_head(url)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    events = []
    verify = startup_recovery.verify_before_migration
    load = api.load_crypto
    open_manager = api.open_manager

    def assert_owned(stage):
        events.append(stage)
        with pytest.raises(ownership.OwnershipBusy):
            ownership.acquire(url)

    def checked_verify(*args):
        assert_owned('preflight')
        return verify(*args)

    def checked_load(*args):
        assert_owned('load')
        if failure == 'load':
            raise RuntimeError('load failure')
        return load(*args)

    async def checked_manager(*args, **kwargs):
        assert_owned('manager')
        assert kwargs.get('owner') is not None
        if failure == 'manager':
            raise RuntimeError('manager failure')
        return await open_manager(*args, **kwargs)

    monkeypatch.setattr(startup_recovery, 'verify_before_migration', checked_verify)
    monkeypatch.setattr(api, 'load_crypto', checked_load)
    monkeypatch.setattr(api, 'open_manager', checked_manager)
    app = api.create_app(migrate=False)
    if failure:
        with pytest.raises(RuntimeError):
            async with app.router.lifespan_context(app):
                pytest.fail('startup should fail')
    else:
        async with app.router.lifespan_context(app):
            assert_owned('running')
    assert events == (['preflight', 'load'] if failure == 'load' else
                      ['preflight', 'load', 'manager'] + ([] if failure else ['running']))
    owner = ownership.acquire(url)
    owner.release()
