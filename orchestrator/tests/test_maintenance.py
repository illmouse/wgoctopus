import sys

import pytest
from sqlalchemy import event

from wgoctopus_orch import __main__ as cli
from wgoctopus_orch import api, backup, db, ownership, restore_transaction, startup_recovery


@pytest.fixture
def url(tmp_path, monkeypatch):
    value = f'sqlite:///{tmp_path}/live'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', value)
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    monkeypatch.setenv('WGOCTOPUS_API_ALLOW_NO_AUTH', 'true')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    return value


def blocked(url):
    with pytest.raises(ownership.OwnershipBusy):
        ownership.maintenance_lock(url, exclusive=True)


@pytest.mark.asyncio
async def test_first_start_through_dispose(url, tmp_path, monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    app = api.create_app(migrate=True)
    stages = []

    initialize = startup_recovery.initialize_missing
    upgrade = db.upgrade_to_head

    def staged_upgrade(target):
        assert target != url
        assert not (tmp_path / 'live').exists()
        blocked(url)
        stages.append('staged upgrade')
        return upgrade(target)

    monkeypatch.setattr(db, 'upgrade_to_head', staged_upgrade)

    def migrate(target, *, crypto=None):
        blocked(url)
        assert not (tmp_path / 'live').exists()
        stages.append('migration')
        result = initialize(target, crypto=crypto)
        assert (tmp_path / 'live').exists()
        blocked(url)
        return result

    monkeypatch.setattr(startup_recovery, 'initialize_missing', migrate)

    @event.listens_for(app.state.sessions.kw['bind'], 'engine_disposed')
    def disposed(_engine):
        blocked(url)
        stages.append('dispose')

    async with app.router.lifespan_context(app):
        blocked(url)
        backup.create_backup(url, tmp_path / 'snapshot')
    assert stages == ['migration', 'staged upgrade', 'dispose']
    with ownership.maintenance_lock(url, exclusive=True):
        pass


@pytest.mark.asyncio
async def test_no_first_open_while_offline_or_pending(url, tmp_path, monkeypatch):
    app = api.create_app(migrate=True)
    monkeypatch.setattr(api, 'upgrade_to_head', lambda *_: pytest.fail('migration'))
    with ownership.maintenance_lock(url, exclusive=True), pytest.raises(ownership.OwnershipBusy):
        async with app.router.lifespan_context(app):
            pytest.fail('started')
    (tmp_path / 'live.restore.json').symlink_to('absent')
    with pytest.raises(ownership.OwnershipError, match='Pending restore'):
        async with app.router.lifespan_context(app):
            pytest.fail('started')
    assert not (tmp_path / 'live').exists()


@pytest.mark.parametrize('args', [
    ['export-key', '--stdout'], ['rotate-master-key', '--generate'], ['rotate-keys'], ['reset-token'],
    ['bootstrap', '--file', 'unused'], ['backup', '--out', 'unused'],
])
def test_pending_blocks_cli(url, tmp_path, monkeypatch, capsys, args):
    (tmp_path / 'live').touch()
    (tmp_path / 'live.restore.json').write_bytes(b'broken')
    monkeypatch.setattr(db.command, 'upgrade', lambda *_: pytest.fail('migration'))
    monkeypatch.setattr(db, 'make_engine', lambda *_: pytest.fail('engine'))
    monkeypatch.setattr(backup, '_connect_source', lambda *_: pytest.fail('backup'))
    monkeypatch.setattr(sys, 'argv', ['orch', *args, '--db', url])
    assert cli.main() == 1
    assert 'Pending restore' in capsys.readouterr().err
    with ownership.maintenance_lock(url, exclusive=True):
        pass


def test_cli_exception_disposes_before_recovery(url, tmp_path):
    live = tmp_path / 'live'
    db.upgrade_to_head(url)
    seen = []
    with pytest.raises(ValueError, match='abort'), db.cli_engine(url, migrate=False) as engine:
        @event.listens_for(engine, 'engine_disposed')
        def disposed(_engine):
            blocked(url)
            seen.append(True)

        with pytest.raises(ownership.OwnershipBusy):
            restore_transaction.recover(live, b'', expected_revision='head', maintenance=True)
        raise ValueError('abort')
    assert seen
    assert restore_transaction.recover(live, b'', expected_revision='head', maintenance=True) is None


def test_dev_seed_holds_barrier_through_dispose(url, monkeypatch):
    import importlib.util
    from pathlib import Path

    spec = importlib.util.spec_from_file_location('dev_seed', Path(__file__).parents[1] / 'dev' / 'seed.py')
    seed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(seed)
    db.upgrade_to_head(url)
    stages = []
    monkeypatch.setattr(db, 'upgrade_to_head', lambda _url: blocked(url))

    def run_seed(_url, factory):
        blocked(url)
        event.listen(factory.kw['bind'], 'engine_disposed', lambda _engine: (blocked(url), stages.append('disposed')))
        stages.append('seeded')

    monkeypatch.setattr(seed, '_seed', run_seed)
    seed.main()
    assert stages == ['seeded', 'disposed']
    with ownership.maintenance_lock(url, exclusive=True):
        pass


def test_checked_out_connection_survives_dispose(url, tmp_path):
    engine = db.make_engine(url)
    with ownership.maintenance_lock(url, exclusive=True), pytest.raises(ownership.OwnershipBusy):
        engine.connect()
    live = tmp_path / 'live'
    assert not live.exists()
    with engine.connect() as conn:
        engine.dispose()
        assert conn.exec_driver_sql('SELECT 1').scalar() == 1
        with pytest.raises(ownership.OwnershipBusy):
            restore_transaction.restore(live, tmp_path / 'snapshot', b'', expected_revision='head', maintenance=True)
    with ownership.maintenance_lock(url, exclusive=True):
        (tmp_path / 'live.restore.quarantine').touch()
    with pytest.raises(ownership.OwnershipError, match='quarantine'):
        engine.connect()


@pytest.mark.asyncio
async def test_workers_require_scope(url, tmp_path, crypto):
    from wgoctopus_orch.config import Settings
    from wgoctopus_orch.reconciler import build_reconciler
    from wgoctopus_orch.transport import SshTunnelTransport

    settings = Settings()
    engine = db.make_engine(url)
    factory = db.make_session_factory(engine)
    for unsupported in (None, factory):
        with pytest.raises(ownership.OwnershipError):
            build_reconciler(settings, unsupported)
        with pytest.raises(ownership.OwnershipError):
            SshTunnelTransport(settings, crypto=crypto, session_factory=unsupported)
    assert not (tmp_path / 'live').exists()
    with db.consumer_scope(factory):
        worker = build_reconciler(settings, factory)
        transport = SshTunnelTransport(settings, crypto=crypto, pool=worker.ssh_pool)
        with pytest.raises(ownership.OwnershipBusy):
            restore_transaction.restore(tmp_path / 'live', tmp_path / 'snapshot', b'',
                                        expected_revision='head', maintenance=True)
        await transport.close()
        blocked(url)
    with ownership.maintenance_lock(url, exclusive=True):
        engine.dispose()


@pytest.mark.asyncio
async def test_injected_engine_scope(url, tmp_path, crypto, monkeypatch):
    from sqlalchemy import create_engine

    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', 'invalid')
    unsafe = create_engine(url)
    for factory in (lambda: None, db.make_session_factory(unsafe)):
        app = api.create_app(session_factory=factory, crypto=crypto)
        with pytest.raises(ownership.OwnershipError):
            async with app.router.lifespan_context(app):
                pytest.fail('started')
    unsafe.dispose()
    assert not (tmp_path / 'live').exists()
    db.upgrade_to_head(url)
    engine = db.make_engine(url)
    factory = db.make_session_factory(engine)
    app = api.create_app(session_factory=factory, crypto=crypto)
    with ownership.maintenance_lock(url, exclusive=True), pytest.raises(ownership.OwnershipBusy):
        async with app.router.lifespan_context(app):
            pytest.fail('started')
    async with app.router.lifespan_context(app):
        blocked(url)
    with ownership.maintenance_lock(url, exclusive=True):
        pass
    engine.dispose()


def test_import_reader_rejects_live_database_during_maintenance(url, tmp_path):
    from wgoctopus_orch.importer import import_source

    live = tmp_path / 'live'
    live.touch()
    with ownership.maintenance_lock(url, exclusive=True):
        with pytest.raises(ValueError, match='live database'):
            with import_source(live, live_url=url):
                pytest.fail('opened')
