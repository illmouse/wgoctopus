import pytest

from wgoctopus_orch import api, db, ownership, restore_transaction, startup_recovery


@pytest.mark.asyncio
@pytest.mark.parametrize('missing', [False, True])
async def test_classification_holds_owner_and_shared_maintenance(tmp_path, monkeypatch, missing):
    path = tmp_path / 'race.db'
    url = f'sqlite:///{path}'
    if not missing:
        db.upgrade_to_head(url)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    original = startup_recovery.recovery_reason
    events = []

    def classify(actual_url):
        events.append('classify')
        with pytest.raises(ownership.OwnershipBusy):
            (restore_transaction._reserve_missing(path) if missing else ownership.acquire(url))
        with pytest.raises(ownership.OwnershipBusy):
            ownership.maintenance_lock(url, exclusive=True)
        return original(actual_url)

    async def stop_at_handoff(*args, **kwargs):
        events.append('handoff')
        assert kwargs['owner']._fd is not None
        with pytest.raises(ownership.OwnershipBusy):
            ownership.acquire(url)
        raise RuntimeError('stop')

    monkeypatch.setattr(startup_recovery, 'recovery_reason', classify)
    monkeypatch.setattr(api, 'open_manager', stop_at_handoff)
    app = api.create_app(migrate=True)
    with pytest.raises(RuntimeError, match='stop'):
        async with app.router.lifespan_context(app):
            pytest.fail('must stop at handoff')
    assert events == ['classify', 'handoff']
    with ownership.acquire(url):
        pass


@pytest.mark.asyncio
async def test_busy_owner_prevents_classification(tmp_path, monkeypatch):
    path = tmp_path / 'race.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setattr(startup_recovery, 'recovery_reason', lambda url: pytest.fail('classified without ownership'))
    app = api.create_app()
    with ownership.acquire(url):
        with pytest.raises(RuntimeError, match='ownership is busy'):
            async with app.router.lifespan_context(app):
                pytest.fail('must reject competing owner')
