import asyncio
import sqlite3

import pytest

from wgoctopus_orch import __main__ as cli, startup_recovery


@pytest.mark.parametrize(('reason', 'category'), [
    ('missing', 'Database missing; use recovery before startup'),
    ('corrupt', 'Database corrupt; use recovery before startup'),
    ('uninitialized', 'Database uninitialized; use recovery before startup'),
    ('schema mismatch', 'Database schema mismatch; use recovery before startup'),
    ('integrity check inconclusive', 'Database integrity check inconclusive; use recovery before startup'),
    ('open failed', 'Database open failed; use recovery before startup'),
    ('access error', 'Database access error'),
    ('unknown-secret', 'Application startup failed'),
])
def test_outer_wrapper_real_lifespan(tmp_path, monkeypatch, reason, category):
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{tmp_path / "live"}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.delenv('WGOCTOPUS_AUTO_INIT', raising=False)
    monkeypatch.setattr(cli.sys, 'argv', ['wgoctopus_orch'])
    monkeypatch.setattr(startup_recovery, 'select_recovery', lambda **kwargs: False)

    def classify(*args):
        if reason == 'access error':
            raise sqlite3.DatabaseError('unknown-secret')
        return reason

    monkeypatch.setattr(startup_recovery, 'recovery_reason', classify)
    messages = []

    async def receive():
        return {'type': 'lifespan.startup'}

    async def send(message):
        messages.append(message)

    def run(app, **kwargs):
        with pytest.raises(RuntimeError) as error:
            asyncio.run(asyncio.wait_for(app({'type': 'lifespan'}, receive, send), 5))
        assert str(error.value) == f'{category}; see docs/backup-restore.md'
        assert 'unknown-secret' not in str(error.value)

    monkeypatch.setattr(cli.uvicorn, 'run', run)
    cli.main()
    assert messages == [{'type': 'lifespan.startup.failed', 'message':
                         f'{category}; stop the API and follow the offline procedure in docs/backup-restore.md'}]
    assert 'unknown-secret' not in repr(messages)
