import asyncio

import pytest
from fastapi import FastAPI


@pytest.mark.asyncio
@pytest.mark.parametrize('wrapper', ['api', 'main'])
@pytest.mark.parametrize('stage', ['startup', 'before_shutdown', 'shutdown', 'after_shutdown', 'reported_failure'])
async def test_failure_sequence_is_sanitized_and_bounded(monkeypatch, wrapper, stage):
    from wgoctopus_orch import __main__, api, startup_recovery

    async def failing_app(scope, receive, send):
        await receive()
        if stage == 'startup':
            raise ValueError('private-sentinel')
        await send({'type': 'lifespan.startup.complete'})
        if stage == 'before_shutdown':
            raise ValueError('private-sentinel')
        await receive()
        if stage == 'after_shutdown':
            await send({'type': 'lifespan.shutdown.complete'})
        elif stage == 'reported_failure':
            await send({'type': 'lifespan.shutdown.failed', 'message': 'private-sentinel'})
        raise ValueError('private-sentinel')

    if wrapper == 'api':
        async def patched_call(self, scope, receive, send):
            await failing_app(scope, receive, send)
        monkeypatch.setattr(FastAPI, '__call__', patched_call)
        app = api._SafeServerApp()
    else:
        captured = []
        monkeypatch.setattr(startup_recovery, 'select_recovery', lambda **kwargs: False)
        monkeypatch.setattr(api, 'create_app', lambda **kwargs: failing_app)
        monkeypatch.setattr(__main__.uvicorn, 'run', lambda app, **kwargs: captured.append(app))
        monkeypatch.setattr(__main__.sys, 'argv', ['wgoctopus'])
        __main__.main()
        app = captured[0]

    events = iter([{'type': 'lifespan.startup'}, {'type': 'lifespan.shutdown'}])
    messages = []

    async def receive():
        return next(events)

    async def send(message):
        messages.append(message)

    with pytest.raises(RuntimeError) as error:
        await asyncio.wait_for(app({'type': 'lifespan'}, receive, send), timeout=2)
    expected = {
        'startup': ['lifespan.startup.failed'],
        'before_shutdown': ['lifespan.startup.complete'],
        'shutdown': ['lifespan.startup.complete', 'lifespan.shutdown.failed'],
        'after_shutdown': ['lifespan.startup.complete', 'lifespan.shutdown.complete'],
        'reported_failure': ['lifespan.startup.complete', 'lifespan.shutdown.failed'],
    }
    assert [message['type'] for message in messages] == expected[stage]
    assert 'private-sentinel' not in repr(messages)
    assert 'private-sentinel' not in str(error.value)
