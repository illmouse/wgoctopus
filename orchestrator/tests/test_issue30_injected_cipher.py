import sqlite3

import pytest
from cryptography.fernet import Fernet
from httpx import ASGITransport, AsyncClient

from wgoctopus_orch import api, db, keystore
from wgoctopus_orch.crypto import Crypto
from test_issue30_snapshot_preflight import old_database


@pytest.mark.asyncio
@pytest.mark.parametrize('old', [False, True])
@pytest.mark.parametrize('configured', ['absent', 'wrong'])
@pytest.mark.parametrize('valid', [False, True])
async def test_factory_injected_cipher(tmp_path, monkeypatch, old, configured, valid):
    path = tmp_path / 'live.db'
    url = f'sqlite:///{path}'
    if old:
        old_database(path, '0022_crypto_keys')
    else:
        db.upgrade_to_head(url)
    dek, kek = Fernet.generate_key(), Fernet.generate_key()
    with sqlite3.connect(path) as conn:
        conn.execute('INSERT INTO crypto_keys (version, wrapped_dek, canary, kek_fingerprint, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?)',
                     (1, keystore._wrap(kek, dek), Fernet(dek).encrypt(keystore.CANARY_PLAIN.encode()).decode(),
                      keystore.fingerprint(kek), 1, '2020-01-01'))
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    if configured == 'wrong':
        monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', Fernet.generate_key().decode())
    else:
        monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    before = path.read_bytes()
    app = api.create_app(crypto=Crypto(dek if valid else Fernet.generate_key()))
    if not valid:
        with pytest.raises(RuntimeError, match='Master key could not be loaded or verified'):
            async with app.router.lifespan_context(app):
                pytest.fail('startup must fail')
        assert path.read_bytes() == before
    else:
        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=ASGITransport(app=app), base_url='http://test') as client:
                response = await client.get('/healthz')
                assert response.status_code == 200


@pytest.mark.asyncio
async def test_fresh_init_wrong_injected_cipher_is_not_published(tmp_path, monkeypatch):
    path = tmp_path / 'fresh.db'
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{path}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    monkeypatch.setenv('WGOCTOPUS_MASTER_KEY', Fernet.generate_key().decode())
    app = api.create_app(crypto=Crypto(Fernet.generate_key()))
    with pytest.raises(RuntimeError, match='Master key could not be loaded or verified'):
        async with app.router.lifespan_context(app):
            pytest.fail('startup must fail')
    assert not path.exists()
