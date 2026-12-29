import socket
import threading
import time

import pytest
import uvicorn

from wgoctopus_orch.recovery_api import create_recovery_app

playwright = pytest.importorskip('playwright.sync_api')


def test_recovery_page_mobile_and_desktop(tmp_path):
    app = create_recovery_app(token='secret', expires_at=time.monotonic() + 60,
                              backup_dir=tmp_path, master_key=None, expected_revision='head')
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    sock.listen()
    url = f'http://127.0.0.1:{sock.getsockname()[1]}'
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
                for width in (390, 1280):
                    page = browser.new_page(viewport={'width': width, 'height': 800})
                    page.goto(url + '/recovery')
                    page.get_by_label('Temporary recovery token').fill('secret')
                    page.get_by_role('button', name='Connect').click()
                    page.get_by_text('Server master key is unavailable.', exact=False).wait_for()
                    assert page.locator('#token').input_value() == ''
                    assert page.evaluate('localStorage.length + sessionStorage.length') == 0
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                    page.get_by_label('Snapshot source').select_option('upload')
                    assert page.get_by_label('Snapshot file (maximum 64 MiB)').is_visible()
                    page.get_by_role('button', name='Validate snapshot').click()
                    page.get_by_text('Select a snapshot file.').wait_for()
                    assert page.get_by_role('button', name='Restore snapshot').is_disabled()
                    page.close()
            finally:
                browser.close()
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        sock.close()
        assert not thread.is_alive()
