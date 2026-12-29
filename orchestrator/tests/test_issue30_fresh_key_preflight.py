import pytest
from cryptography.fernet import Fernet

from wgoctopus_orch import api, db
from wgoctopus_orch.crypto import Crypto


@pytest.mark.asyncio
@pytest.mark.parametrize('entry', ['factory', 'cli'])
@pytest.mark.parametrize('configuration', ['invalid', 'unreadable', 'valid'])
async def test_fresh_key_preflight(tmp_path, monkeypatch, entry, configuration):
    path = tmp_path / 'live.db'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{path}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    if configuration == 'invalid':
        monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', 'not-a-fernet-key')
    elif configuration == 'unreadable':
        monkeypatch.setenv('WGOCTOPUS_MASTER_KEY_FILE', str(tmp_path / 'missing.key'))
    else:
        monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', Fernet.generate_key().decode())

    async def start():
        if entry == 'factory':
            app = api.create_app()
            async with app.router.lifespan_context(app):
                assert path.exists()
        else:
            with db.cli_engine(f'sqlite:///{path}', allow_init=True):
                assert path.exists()

    if configuration == 'valid':
        await start()
        assert path.exists()
    else:
        with pytest.raises(RuntimeError):
            await start()
        assert not path.exists()
        assert not (tmp_path / 'master.key').exists()
        assert not list(tmp_path.glob('tmp*'))


@pytest.mark.asyncio
@pytest.mark.parametrize('source', ['env', 'data_dir'])
@pytest.mark.parametrize('matching', [True, False])
async def test_injected_cipher_empty_database_requires_verifiable_key(tmp_path, monkeypatch, source, matching):
    path = tmp_path / 'live.db'
    key = Fernet.generate_key()
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{path}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    if source == 'env':
        monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', key.decode())
    else:
        key_file = tmp_path / 'master.key'
        key_file.write_bytes(key)
        key_file.chmod(0o600)
    app = api.create_app(crypto=Crypto(key if matching else Fernet.generate_key()))
    if source == 'env' and matching:
        async with app.router.lifespan_context(app):
            assert path.exists()
    else:
        with pytest.raises(RuntimeError):
            async with app.router.lifespan_context(app):
                pytest.fail('must not start with an unverifiable cipher')
        assert not path.exists()
    if source == 'data_dir':
        assert key_file.read_bytes() == key
        assert not (tmp_path / 'master.key.new').exists()
