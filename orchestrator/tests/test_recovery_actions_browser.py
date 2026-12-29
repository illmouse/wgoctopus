import contextlib
import json
import socket
import sys
import threading
import time

import pytest
import uvicorn

from wgoctopus_orch import db, fresh_init, keystore, ownership
from wgoctopus_orch.recovery_api import create_recovery_app

playwright = pytest.importorskip('playwright.sync_api')
pytest_plugins = ['test_recovery_validation']


@contextlib.contextmanager
def listener(app):
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    sock.listen()
    url = f'http://127.0.0.1:{sock.getsockname()[1]}'
    server = uvicorn.Server(uvicorn.Config(app, log_level='error', lifespan='off'))
    thread = threading.Thread(target=server.run, kwargs={'sockets': [sock]})
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(.025)
        assert server.started
        yield url
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        sock.close()
        if sys.exc_info()[0] is None:
            assert not thread.is_alive()


@pytest.fixture
def browser():
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        yield browser
        browser.close()


def connect(page, url):
    page.goto(url + '/recovery')
    page.get_by_label('Temporary recovery token').fill('secret')
    page.get_by_role('button', name='Connect').click()
    playwright.expect(page.locator('#operations')).to_be_visible()


def app_for(tmp_path, key, target, events, **kwargs):
    return create_recovery_app(token='secret', expires_at=time.monotonic() + 120,
        backup_dir=tmp_path, master_key=key, expected_revision=kwargs.pop('revision', 'head'),
        database=target, restart=lambda: events.append('restart'), **kwargs)


@pytest.mark.parametrize('source', ['local', 'upload'])
@pytest.mark.parametrize('width', [390, 1280])
def test_successful_restore(snapshot, browser, source, width):
    path, key = snapshot
    target = path.parent / 'live.db'
    events = []
    with listener(app_for(path.parent, key, target, events)) as url:
        page = browser.new_page(viewport={'width': width, 'height': 800})
        try:
            connect(page, url)
            if source == 'upload':
                page.get_by_label('Snapshot source').select_option('upload')
                page.get_by_label('Snapshot file (maximum 64 MiB)').set_input_files(str(path))
            else:
                page.get_by_label('Server backup', exact=True).select_option(path.name)
            page.get_by_role('button', name='Validate snapshot').click()
            playwright.expect(page.locator('#message')).to_contain_text('Snapshot validated')
            page.get_by_role('button', name='Restore snapshot').click()
            playwright.expect(page.locator('#message')).to_contain_text('confirm maintenance')
            maintenance = page.get_by_label('I stopped all external SQLite clients', exact=False)
            restore = page.get_by_role('button', name='Restore snapshot')
            playwright.expect(restore).to_be_enabled()
            playwright.expect(maintenance).to_be_enabled()
            playwright.expect(maintenance).not_to_be_checked()
            maintenance.check()
            playwright.expect(maintenance).to_be_checked()
            restore.click()
            playwright.expect(page.locator('#message')).to_contain_text('Snapshot installed')
            assert target.read_bytes() == path.read_bytes()
            assert ownership.quarantine_path(target).exists()
            assert events == ['restart']
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            assert page.locator('#token').input_value() == ''
            assert page.evaluate('localStorage.length + sessionStorage.length') == 0
        finally:
            if sys.exc_info()[0] is None:
                page.close()
            else:
                with contextlib.suppress(Exception):
                    page.close()


def test_fresh_init(browser, tmp_path, monkeypatch):
    monkeypatch.setenv('WGOCTOPUS_DATABASE_URL', f'sqlite:///{tmp_path / "live.db"}')
    monkeypatch.setenv('WGOCTOPUS_DATA_DIR', str(tmp_path))
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY', raising=False)
    monkeypatch.delenv('WGOCTOPUS_MASTER_KEY_FILE', raising=False)
    target = tmp_path / 'live.db'
    events = []
    with listener(app_for(tmp_path, None, target, events, missing=True, revision=db.migration_head())) as url:
        page = browser.new_page()
        connect(page, url)
        page.get_by_role('button', name='Initialize empty database').click()
        playwright.expect(page.locator('#message')).to_contain_text('Confirm maintenance')
        assert not target.exists()
        page.get_by_label('I stopped all external SQLite clients', exact=False).check()
        page.get_by_label('I understand this creates an empty database.').check()
        page.get_by_role('button', name='Initialize empty database').click()
        playwright.expect(page.locator('#message')).to_contain_text('Empty database initialized')
        fresh_init.validate_snapshot(target, keystore.read_key_file(tmp_path / 'master.key'), expected_revision=db.migration_head())
        assert events == ['restart']
        page.close()


def test_release_quarantine(snapshot, browser):
    path, key = snapshot
    target = path.parent / 'live.db'
    target.write_bytes(path.read_bytes())
    marker = ownership.quarantine_path(target)
    marker.write_text('quarantined')
    events = []
    with listener(app_for(path.parent, key, target, events, quarantined=True)) as url:
        page = browser.new_page()
        connect(page, url)
        page.get_by_role('button', name='Release quarantine', exact=True).click()
        playwright.expect(page.locator('#message')).to_contain_text('Confirm the stale snapshot risk')
        assert marker.exists()
        page.get_by_label('I accept the stale snapshot risk', exact=False).check()
        page.get_by_role('button', name='Release quarantine', exact=True).click()
        playwright.expect(page.locator('#message')).to_contain_text('Quarantine released')
        assert not marker.exists()
        assert events == ['restart']
        page.close()


def test_disconnect_is_uncertain(snapshot, browser):
    path, key = snapshot
    events = []
    with listener(app_for(path.parent, key, path.parent / 'live.db', events)) as url:
        page = browser.new_page()
        connect(page, url)
        page.get_by_label('Server backup', exact=True).select_option(path.name)
        page.get_by_role('button', name='Validate snapshot').click()
        playwright.expect(page.locator('#message')).to_contain_text('Snapshot validated')
        page.get_by_label('I stopped all external SQLite clients', exact=False).check()
        page.route('**/restore/local/**', lambda route: route.abort())
        page.get_by_role('button', name='Restore snapshot').click()
        playwright.expect(page.locator('#message')).to_contain_text('operation result is unknown')
        playwright.expect(page.locator('#operations')).to_be_hidden()
        assert not events
        page.close()


def test_keyboard_and_accessible_names(browser, tmp_path):
    app = create_recovery_app(token='secret', expires_at=time.monotonic() + 60,
                              backup_dir=tmp_path, master_key=None, expected_revision='head')
    with listener(app) as url:
        page = browser.new_page()
        page.goto(url + '/recovery')
        page.keyboard.press('Tab')
        assert page.evaluate('document.activeElement.id') == 'token'
        page.keyboard.type('secret')
        page.keyboard.press('Tab')
        page.keyboard.press('Enter')
        playwright.expect(page.locator('#operations')).to_be_visible()
        assert page.get_by_role('status').count() == 1
        assert page.get_by_role('heading', name='Database recovery').count() == 1
        assert page.get_by_label('Snapshot source').is_visible()
        page.close()


def test_response_lost_after_restore(snapshot, browser):
    path, key = snapshot
    target = path.parent / 'live.db'
    events = []
    with listener(app_for(path.parent, key, target, events)) as url:
        page = browser.new_page()
        connect(page, url)
        page.get_by_label('Server backup', exact=True).select_option(path.name)
        page.get_by_role('button', name='Validate snapshot').click()
        playwright.expect(page.locator('#message')).to_contain_text('Snapshot validated')
        page.get_by_label('I stopped all external SQLite clients', exact=False).check()

        def lose_response(route):
            assert route.fetch().status == 200
            route.abort()

        page.route('**/restore/local/**', lose_response)
        page.get_by_role('button', name='Restore snapshot').click()
        playwright.expect(page.locator('#message')).to_contain_text('operation result is unknown')
        playwright.expect(page.locator('#operations')).to_be_hidden()
        assert target.read_bytes() == path.read_bytes()
        assert ownership.quarantine_path(target).exists()
        assert events == ['restart']
        page.close()


@pytest.mark.parametrize('action,detail', [
    ('init', 'unsafe initialization state; inspect offline'),
    ('release', 'unsafe quarantine state; inspect offline'),
    ('restore', 'maintenance conflict or unsafe restore state'),
])
@pytest.mark.parametrize('outcome', ['unsafe', 'busy', 'uncertain', 'success'])
def test_destructive_attempt_requires_fresh_confirmations(snapshot, browser, action, detail, outcome):
    path, key = snapshot
    events = []
    with listener(app_for(path.parent, key, path.parent / 'live.db', events,
                          missing=action == 'init', quarantined=action == 'release')) as url:
        page = browser.new_page()
        connect(page, url)
        if action == 'restore':
            page.locator('#backup').select_option(path.name)
            page.locator('#validate').click()
            playwright.expect(page.locator('#message')).to_contain_text('Snapshot validated')
        # Also check hidden confirmations: a later status must not inherit them.
        page.evaluate("['maintenance', 'confirm-init', 'confirm-release'].forEach(id => document.getElementById(id).checked = true)")
        endpoint = {'init': '**/fresh-init', 'release': '**/quarantine/release',
                    'restore': '**/restore/local/**'}[action]
        requests = []

        def respond(route):
            requests.append(route.request.url)
            if outcome == 'uncertain':
                route.abort()
            else:
                code = 200 if outcome == 'success' else 409
                body = '{}' if code == 200 else json.dumps(
                    {'detail': detail if outcome == 'unsafe' else 'recovery operation in progress'})
                route.fulfill(status=code, content_type='application/json', body=body)

        page.route(endpoint, respond)
        page.locator({'init': '#initialize', 'release': '#release', 'restore': '#restore'}[action]).click()
        if outcome == 'busy':
            playwright.expect(page.locator('#message')).to_contain_text('recovery operation in progress')
            playwright.expect(page.locator('#operations')).to_be_visible()
        else:
            playwright.expect(page.locator('#operations')).to_be_hidden()
            if outcome == 'unsafe':
                playwright.expect(page.locator('#message')).to_contain_text('inspect server state offline')
        for selector in ('#maintenance', '#confirm-init', '#confirm-release'):
            assert not page.locator(selector).is_checked()
        assert len(requests) == 1
        if outcome == 'busy' and action != 'restore':
            page.locator({'init': '#initialize', 'release': '#release'}[action]).click()
            playwright.expect(page.locator('#message')).to_contain_text('Confirm')
            assert len(requests) == 1
        page.close()


def test_reconnect_clears_all_confirmations(snapshot, browser):
    path, key = snapshot
    with listener(app_for(path.parent, key, path.parent / 'live.db', [])) as url:
        page = browser.new_page()
        connect(page, url)
        page.evaluate("['maintenance', 'confirm-init', 'confirm-release'].forEach(id => document.getElementById(id).checked = true)")
        page.locator('#token').fill('secret')
        page.get_by_role('button', name='Connect').click()
        playwright.expect(page.locator('#message')).to_contain_text('Connected.')
        for selector in ('#maintenance', '#confirm-init', '#confirm-release'):
            assert not page.locator(selector).is_checked()
        page.close()
