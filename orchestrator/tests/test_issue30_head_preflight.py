import pytest
from cryptography.fernet import Fernet

from wgoctopus_orch import api, db, startup_recovery


@pytest.mark.asyncio
@pytest.mark.parametrize('entry', ['module', 'factory'])
@pytest.mark.parametrize('migrate', [False, True])
async def test_head_startup_needs_no_temporary_directory(tmp_path, monkeypatch, entry, migrate):
    path = tmp_path / 'head.db'
    url = f'sqlite:///{path}'
    db.upgrade_to_head(url)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', Fernet.generate_key().decode())
    monkeypatch.setenv('WGOCTOPUS_AUTO_MIGRATE', str(migrate).lower())
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')

    def unavailable(*args, **kwargs):
        raise OSError('temporary directory unavailable')

    monkeypatch.setattr(startup_recovery.tempfile, 'TemporaryDirectory', unavailable)
    if entry == 'module':
        assert startup_recovery.select_recovery(prepare=True) is False
    else:
        app = api.create_app(migrate=migrate)
        async with app.router.lifespan_context(app):
            pass
