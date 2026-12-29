import asyncio
import sqlite3

import pytest
from sqlalchemy import text

from wgoctopus_orch import api, db, keystore, startup_recovery


@pytest.mark.parametrize('entry', ['factory', 'module'])
@pytest.mark.parametrize('failure', ['dbapi', 'sqlite', 'key_file'])
def test_load_crypto_failure_protocol(tmp_path, monkeypatch, caplog, entry, failure):
    from wgoctopus_orch import __main__ as cli

    url = f'sqlite:///{tmp_path / "live.db"}'
    db.upgrade_to_head(url)
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', url)
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    secret = 'private_load_crypto_sentinel'
    actual_load = api.load_crypto
    injected = []

    def load(*args, **kwargs):
        if failure == 'key_file':
            def fail_key(*args):
                injected.append(failure)
                raise PermissionError(secret)
            monkeypatch.setattr(keystore, 'find_kek', fail_key)
        else:
            def fail_query(session):
                injected.append(failure)
                if failure == 'sqlite':
                    raise sqlite3.OperationalError(secret)
                session.execute(text(f'SELECT * FROM {secret}'))
            monkeypatch.setattr(keystore, '_active_row', fail_query)
        return actual_load(*args, **kwargs)

    monkeypatch.setattr(api, 'load_crypto', load)
    category = ('Master key could not be loaded or verified' if failure == 'key_file'
                else 'Database access error')
    messages = []

    async def receive():
        return {'type': 'lifespan.startup'}

    async def send(message):
        messages.append(message)

    def exercise(app):
        with pytest.raises(RuntimeError) as error:
            asyncio.run(asyncio.wait_for(app({'type': 'lifespan'}, receive, send), 5))
        assert category in str(error.value)
        assert secret not in str(error.value)

    if entry == 'factory':
        exercise(api.create_app())
        suffix = 'see docs/backup-restore.md'
    else:
        monkeypatch.setattr(startup_recovery, 'select_recovery', lambda **kwargs: False)
        monkeypatch.setattr(cli.sys, 'argv', ['wgoctopus_orch'])
        monkeypatch.setattr(cli.uvicorn, 'run', lambda app, **kwargs: exercise(app))
        cli.main()
        suffix = 'stop the API and follow the offline procedure in docs/backup-restore.md'

    assert injected == [failure]
    assert messages == [{'type': 'lifespan.startup.failed', 'message': f'{category}; {suffix}'}]
    assert secret not in repr(messages) + caplog.text
