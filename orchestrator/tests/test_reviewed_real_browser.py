"""Real-route browser checks with a local app and mocked agent."""
import socket
import threading
import time

import pytest
import uvicorn
from fastapi.testclient import TestClient

playwright = pytest.importorskip('playwright.sync_api')
from test_reviewed_binding import Transport
from test_smoke import PW, add_node, build
from wgoctopus_orch import reviewed_apply, revision_history, webauth
from wgoctopus_orch.models import Node


def test_real_routes_diff_stale_uncertain(tmp_path, crypto, monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_REVIEWED_EXECUTION', 'true')
    app, sessions, engine = build(tmp_path, crypto, monkeypatch)
    with sessions.begin() as s:
        webauth.create_account(s, 'admin', PW, 'admin')
    with TestClient(app) as client:
        node_id = add_node(client)['id']
    with sessions.begin() as s:
        transport = Transport(s.get(Node, node_id))
        revision_history.record_revision(s, node_id, 1, 'a' * 64, {'historical_marker': 'before'}, crypto)
        revision_history.record_revision(s, node_id, 2, 'b' * 64, {'historical_marker': 'after'}, crypto)
    app.state.reconciler.transport_factory = lambda node: transport
    app.state.reconciler.session_factory = sessions
    state = {'revision': 4, 'interfaces': []}
    monkeypatch.setattr(reviewed_apply, 'current_state', lambda *args: state.copy())
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    sock.listen()
    base = f'http://127.0.0.1:{sock.getsockname()[1]}'
    server = uvicorn.Server(uvicorn.Config(app, log_level='error', lifespan='off'))
    thread = threading.Thread(target=server.run, kwargs={'sockets': [sock]})
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(.05)
        assert server.started
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                for width in (1280, 390):
                    page = browser.new_page(viewport={'width': width, 'height': 800})
                    assert page.request.post(base + '/auth/login', data={'username': 'admin', 'password': PW}).status == 200
                    for scenario in ('local_stale', 'agent_stale', 'uncertain'):
                        state['revision'] = 4
                        transport.status = 409 if scenario == 'agent_stale' else 503
                        transport.calls.clear()
                        page.goto(base + f'/ui/nodes/{node_id}?diff=2')
                        panel = page.locator('[data-reviewed-plan]')
                        assert page.get_by_text('Historical revision difference, not a reviewed live change plan.').is_visible()
                        assert page.get_by_text('$.historical_marker').is_visible()
                        assert page.get_by_text('\"before\"', exact=True).is_visible()
                        assert page.get_by_text('\"after\"', exact=True).is_visible()
                        panel.locator('[data-review-request]').click()
                        page.wait_for_function("() => document.querySelector('[data-review-status]').textContent === document.querySelector('[data-reviewed-plan]').dataset.ready")
                        assert 'historical_marker' not in panel.locator('[data-review-result]').inner_text()
                        assert panel.locator('[data-review-result] pre').count() == 1
                        if scenario == 'local_stale':
                            state['revision'] = 5
                        panel.locator('[data-review-ack]').check()
                        panel.locator('[data-review-confirm]').click()
                        expected = 'uncertain' if scenario == 'uncertain' else 'refused'
                        page.wait_for_function("key => document.querySelector('[data-review-status]').textContent === document.querySelector('[data-reviewed-plan]').dataset[key]", arg=expected)
                        text = panel.locator('[data-review-status]').inner_text()
                        assert ('Do not retry' in text) == (scenario == 'uncertain')
                        assert ('new plan explicitly' in text) == (scenario != 'uncertain')
                        assert panel.locator('[data-review-confirm]').is_hidden()
                        page.wait_for_timeout(300)
                        paths = [call[0] for call in transport.calls]
                        assert paths == (['/v1/reviewed-plan'] if scenario == 'local_stale' else ['/v1/reviewed-plan', '/v1/reviewed-execute'])
                    page.close()
            finally:
                browser.close()
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        sock.close()
        engine.dispose()
        assert not thread.is_alive()
