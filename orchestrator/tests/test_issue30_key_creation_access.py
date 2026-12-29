import asyncio

import pytest

from wgoctopus_orch import __main__ as cli, api


@pytest.mark.parametrize('entry', ['factory', 'module'])
def test_key_creation_failure_preserves_database_and_retry(tmp_path, monkeypatch, caplog, entry):
    db_path = tmp_path / 'live.db'
    blocked = tmp_path / 'not-a-directory'
    blocked.write_text('non-directory sentinel')
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{db_path}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(blocked))
    monkeypatch.setenv('WGOCTOPUS_AUTO_INIT', 'true')
    monkeypatch.setenv('WGOCTOPUS_RECONCILER_ENABLED', 'false')
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    monkeypatch.setattr(cli.sys, 'argv', ['wgoctopus_orch'])
    messages = []

    async def run_lifespan(app):
        async def receive():
            return {'type': 'lifespan.startup'}

        async def send(message):
            messages.append(message)

        with pytest.raises(RuntimeError):
            await asyncio.wait_for(app({'type': 'lifespan'}, receive, send), 20)

    def start():
        messages.clear()
        if entry == 'factory':
            asyncio.run(run_lifespan(api.create_app()))
        else:
            monkeypatch.setattr(cli.uvicorn, 'run', lambda app, **kw: asyncio.run(run_lifespan(app)))
            cli.main()
        assert len(messages) == 1
        assert messages[0]['type'] == 'lifespan.startup.failed'
        assert 'Master key could not be loaded or verified' in messages[0]['message']
        assert 'corrupt' not in messages[0]['message'].lower()
        assert 'migration failed' not in messages[0]['message'].lower()
        assert str(blocked) not in repr(messages)

    start()
    assert db_path.exists()
    original = db_path.read_bytes()
    assert original
    start()
    assert db_path.read_bytes() == original
    assert blocked.read_text() == 'non-directory sentinel'
    assert str(blocked) not in caplog.text

    key_dir = tmp_path / 'accessible'
    key_dir.mkdir()
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(key_dir))

    async def retry():
        app = api.create_app()
        async with app.router.lifespan_context(app):
            assert (key_dir / 'master.key').is_file()

    asyncio.run(asyncio.wait_for(retry(), 20))
